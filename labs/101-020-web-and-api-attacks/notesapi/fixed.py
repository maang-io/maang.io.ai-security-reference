"""Notes API, the fixed build. Same routes as vulnerable.py, with the five bugs fixed.

Run it:   uv run python -m notesapi.fixed
It binds to 127.0.0.1 only. Each fix is marked `FIX n` with the reason it holds.
See every change at once:   diff notesapi/vulnerable.py notesapi/fixed.py

Routes (all need `Authorization: Bearer <token>`):
    GET  /me                        who am I
    GET  /notes                     my notes
    POST /notes                     create a note            {"title": ..., "body": ...}
    GET  /notes/search?q=<text>     my notes whose title contains <text>
    GET  /notes/<id>                one note
    POST /notes/export              archive my notes         {"filename": ...}
    POST /notes/import              make a note from a URL   {"url": ...}
    GET  /admin/users               list users               (admin screen)
    POST /admin/users/<name>/role   change a user's role     {"role": "user" | "admin"}
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import subprocess
import sys
from collections.abc import Callable
from urllib.parse import urlsplit

from notesapi.core import ApiError, Request, User, insert_note, main, route, rows_json

BUILD = "fixed"
MAX_IMPORT = 64 * 1024

ANYONE = frozenset({"user", "admin"})
ADMIN_ONLY = frozenset({"admin"})

# FIX 4 (function-level access control). Every handler is listed with the roles that may
# call it, and the check runs on the server for every request. A handler that is missing
# from this table is refused for everyone, so a route added later is closed until someone
# decides who may use it. Hiding the admin screens in the UI was never a check.
ROLES_FOR = {
    "me": ANYONE,
    "list_notes": ANYONE,
    "create_note": ANYONE,
    "search_notes": ANYONE,
    "get_note": ANYONE,
    "export_notes": ANYONE,
    "import_note": ANYONE,
    "list_users": ADMIN_ONLY,
    "set_role": ADMIN_ONLY,
}


def allowed(user: User, handler_name: str) -> bool:
    """Deny by default: no entry in the table means no access."""
    return user.role in ROLES_FOR.get(handler_name, frozenset())


def me(req: Request) -> tuple[int, dict]:
    return 200, {"name": req.user.name, "role": req.user.role}


def list_notes(req: Request) -> tuple[int, dict]:
    rows = req.state.db.execute(
        "SELECT id, owner, title, body FROM notes WHERE owner = ? ORDER BY id", (req.user.name,)
    ).fetchall()
    return 200, {"notes": rows_json(rows)}


def create_note(req: Request) -> tuple[int, dict]:
    title, body = req.body.get("title"), req.body.get("body")
    if not isinstance(title, str) or not isinstance(body, str) or not title:
        raise ApiError(400, "title and body must be strings")
    return 201, {"id": insert_note(req.state.db, req.user.name, title, body)}


def search_notes(req: Request) -> tuple[int, dict]:
    q = req.query.get("q", "")
    # FIX 1 (SQL injection). The SQL text is a constant. The values travel separately, as
    # parameters, so the database never parses them as SQL, whatever characters they hold.
    sql = "SELECT id, owner, title, body FROM notes WHERE owner = ? AND title LIKE ?"
    rows = req.state.db.execute(sql, (req.user.name, f"%{q}%")).fetchall()
    return 200, {"notes": rows_json(rows)}


def get_note(req: Request) -> tuple[int, dict]:
    # FIX 3 (object-level access control). The query asks for this note AND this owner, so
    # a note that belongs to someone else is never loaded. The answer for another user's
    # note is the same 404 as for a note that does not exist, so ids cannot be probed.
    row = req.state.db.execute(
        "SELECT id, owner, title, body FROM notes WHERE id = ? AND owner = ?",
        (int(req.args[0]), req.user.name),
    ).fetchone()
    if row is None:
        raise ApiError(404, "no such note")
    return 200, dict(row)


def export_notes(req: Request) -> tuple[int, dict]:
    filename = str(req.body.get("filename", "notes"))
    # FIX 2, second half. The name also becomes part of a path, so it may hold only
    # characters that mean nothing to a file system: no "/", no "..", no leading "-".
    if not SAFE_FILENAME.fullmatch(filename):
        raise ApiError(400, "filename: 1 to 64 letters, digits, '_' or '-', not starting with '-'")
    src = req.state.export_dir / f"src-{req.user.name}"
    src.mkdir(exist_ok=True)
    rows = req.state.db.execute(
        "SELECT id, title, body FROM notes WHERE owner = ?", (req.user.name,)
    ).fetchall()
    for row in rows:
        (src / f"note-{row['id']}.txt").write_text(f"{row['title']}\n\n{row['body']}\n")
    archive = req.state.export_dir / f"{filename}.tar.gz"
    # FIX 2 (command injection). The command is a list of arguments and no shell
    # runs. tar receives the file name as one argument, so ";", "$( )" and "#" are only
    # characters in a name. There is no shell to read them as syntax.
    command = ["tar", "-czf", str(archive), "-C", str(src), "."]
    done = subprocess.run(command, check=False, capture_output=True, text=True, timeout=10)
    return 200, {"archive": archive.name, "notes": len(rows), "log": done.stdout + done.stderr}


def import_note(req: Request) -> tuple[int, dict]:
    url = str(req.body.get("url", ""))
    # FIX 5 (server-side request forgery). Check where the request will go, then connect
    # to exactly the address that was checked.
    host, address, port, path = check_import_url(
        url, req.state.import_allow_list, req.state.loopback_standins
    )
    text = fetch_checked(host, address, port, path)
    title = f"Imported from {url}"
    note_id = insert_note(req.state.db, req.user.name, title, text)
    return 201, {"id": note_id, "title": title, "body": text}


SAFE_FILENAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}")


def is_internal(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for any address that is not a public internet address.

    That covers loopback (127.0.0.0/8, ::1), private ranges (10/8, 172.16/12, 192.168/16),
    link-local (169.254/16, where cloud metadata services live) and reserved ranges. The
    test is "not public" on purpose: a list of known internal ranges is a deny-list, and a
    deny-list misses the range nobody thought of.
    """
    mapped = getattr(address, "ipv4_mapped", None)  # ::ffff:127.0.0.1 is 127.0.0.1
    if mapped is not None:
        address = mapped
    return not address.is_global or address.is_multicast


def resolve(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Every address the name resolves to, as the operating system would connect to it."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise ApiError(502, "could not resolve the host") from None
    return [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]


def check_import_url(
    url: str,
    allow_list: frozenset[tuple[str, int]],
    loopback_standins: frozenset[tuple[str, int]] = frozenset(),
    resolver: Callable[[str, int], list] = resolve,
) -> tuple[str, str, int, str]:
    """Return (host, address, port, path) for a URL the server may fetch, or raise 403."""
    parts = urlsplit(url)
    # The lab has no TLS. A real service would allow "https" only.
    if parts.scheme != "http":
        raise ApiError(403, "import refused: only http URLs are fetched")
    if parts.username or parts.password or not parts.hostname:
        raise ApiError(403, "import refused: the URL must be http://host[:port]/path")
    try:
        port = parts.port or 80
    except ValueError:
        raise ApiError(403, "import refused: bad port") from None
    host = parts.hostname
    # Check 1: an allow-list of exact destinations. Anything not listed is refused, however
    # the address is spelled ("localhost", "2130706433", "127.1" all fail the same way).
    if (host, port) not in allow_list:
        raise ApiError(403, "import refused: the destination is not on the allow-list")
    # Check 2: an allowed name can still point at an internal address (a wrong DNS record,
    # or a name the attacker controls on a wide allow-list). Look at what it resolves to.
    addresses = resolver(host, port)
    if not addresses:
        raise ApiError(502, "could not resolve the host")
    for address in addresses:
        # Lab only: every lab server is on loopback, so the feed stub's exact (ip, port) is
        # listed as the stand-in for a public host. A real service has no such exception.
        if is_internal(address) and (str(address), port) not in loopback_standins:
            raise ApiError(403, "import refused: the host resolves to an internal address")
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    return host, str(addresses[0]), port, target


def fetch_checked(host: str, address: str, port: int, path: str) -> str:
    """GET the path from the address that was checked. Redirects are not followed."""
    # Connecting to the checked address, not to the name, means a second DNS answer cannot
    # move the request after the check (DNS rebinding).
    conn = http.client.HTTPConnection(address, port, timeout=3)
    try:
        conn.request("GET", path, headers={"Host": f"{host}:{port}"})
        response = conn.getresponse()
        # A redirect is a new destination chosen by the other server. Following it would
        # skip both checks, so it is refused.
        if 300 <= response.status < 400:
            raise ApiError(403, "import refused: redirects are not followed")
        if response.status != 200:
            raise ApiError(502, f"the feed answered {response.status}")
        return response.read(MAX_IMPORT).decode("utf-8", "replace")
    except OSError as err:
        raise ApiError(502, f"could not fetch the URL: {err}") from None
    finally:
        conn.close()


def list_users(req: Request) -> tuple[int, dict]:
    rows = req.state.db.execute("SELECT name, role FROM users ORDER BY id").fetchall()
    return 200, {"users": rows_json(rows)}


def set_role(req: Request) -> tuple[int, dict]:
    name, role = req.args[0], req.body.get("role")
    if role not in ("user", "admin"):
        raise ApiError(400, "role must be 'user' or 'admin'")
    cur = req.state.db.execute("UPDATE users SET role = ? WHERE name = ?", (role, name))
    req.state.db.commit()
    if cur.rowcount == 0:
        raise ApiError(404, "no such user")
    return 200, {"name": name, "role": role}


ROUTES = [
    route("GET", r"/me", me),
    route("GET", r"/notes", list_notes),
    route("POST", r"/notes", create_note),
    route("GET", r"/notes/search", search_notes),
    route("GET", r"/notes/(\d+)", get_note),
    route("POST", r"/notes/export", export_notes),
    route("POST", r"/notes/import", import_note),
    route("GET", r"/admin/users", list_users),
    route("POST", r"/admin/users/(\w+)/role", set_role),
]

if __name__ == "__main__":
    main(sys.modules[__name__])
