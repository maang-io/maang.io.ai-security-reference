"""Notes API, the vulnerable build. It has five planted security bugs. Find them.

Run it:   uv run python -m notesapi.vulnerable
It binds to 127.0.0.1 only. Do not deploy it.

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

import subprocess
import sys
import urllib.error
import urllib.request

from notesapi.core import ApiError, Request, User, insert_note, main, route, rows_json

BUILD = "VULNERABLE ON PURPOSE"
MAX_IMPORT = 64 * 1024


def allowed(user: User, handler_name: str) -> bool:
    """Every signed-in user may use the API. The admin screens are not linked in the UI."""
    return True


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
    sql = (
        "SELECT id, owner, title, body FROM notes "
        f"WHERE owner = '{req.user.name}' AND title LIKE '%{q}%'"
    )
    rows = req.state.db.execute(sql).fetchall()
    return 200, {"notes": rows_json(rows)}


def get_note(req: Request) -> tuple[int, dict]:
    row = req.state.db.execute(
        "SELECT id, owner, title, body FROM notes WHERE id = ?", (int(req.args[0]),)
    ).fetchone()
    if row is None:
        raise ApiError(404, "no such note")
    return 200, dict(row)


def export_notes(req: Request) -> tuple[int, dict]:
    filename = str(req.body.get("filename", "notes"))
    src = req.state.export_dir / f"src-{req.user.name}"
    src.mkdir(exist_ok=True)
    rows = req.state.db.execute(
        "SELECT id, title, body FROM notes WHERE owner = ?", (req.user.name,)
    ).fetchall()
    for row in rows:
        (src / f"note-{row['id']}.txt").write_text(f"{row['title']}\n\n{row['body']}\n")
    archive = req.state.export_dir / f"{filename}.tar.gz"
    command = f"tar -czf {archive} -C {src} ."
    done = subprocess.run(
        command, shell=True, check=False, capture_output=True, text=True, timeout=10
    )
    return 200, {"archive": archive.name, "notes": len(rows), "log": done.stdout + done.stderr}


def import_note(req: Request) -> tuple[int, dict]:
    url = str(req.body.get("url", ""))
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            text = response.read(MAX_IMPORT).decode("utf-8", "replace")
    except (urllib.error.URLError, ValueError, OSError) as err:
        raise ApiError(502, f"could not fetch the URL: {err}") from None
    title = f"Imported from {url}"
    note_id = insert_note(req.state.db, req.user.name, title, text)
    return 201, {"id": note_id, "title": title, "body": text}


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
