"""Shared plumbing for the notes API lab: seed data, request parsing, routing, start-up.

None of the five planted bugs is in this file. The bugs are in vulnerable.py and their
fixes are in fixed.py. Both builds use this file unchanged.

Two things here are simpler than a real service, on purpose, and are not lab findings:
sign-in is a fixed bearer token per user (sessions belong to a later topic), and a crash
returns the exception text (which is what lets you find the SQL injection by its error).
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType
from urllib.parse import parse_qs, urlsplit

from notesapi import stubs

HOST = "127.0.0.1"  # every lab server binds to loopback only
MAX_BODY = 64 * 1024


class ApiError(Exception):
    """Raised by a handler to answer with an HTTP status and a JSON error message."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class User:
    name: str
    role: str  # "user" or "admin"


@dataclass(frozen=True)
class Route:
    method: str
    pattern: re.Pattern[str]
    handler: Callable[[Request], tuple[int, dict]]


def route(method: str, path: str, handler: Callable[[Request], tuple[int, dict]]) -> Route:
    return Route(method, re.compile(path), handler)


@dataclass
class State:
    """What one running server owns."""

    db: sqlite3.Connection
    export_dir: Path
    admin_token: str
    # (host, port) pairs the import feature is meant to fetch from. Only fixed.py reads it.
    import_allow_list: frozenset[tuple[str, int]] = frozenset()
    # Loopback (ip, port) pairs that stand in for public hosts in this lab. See fixed.py.
    loopback_standins: frozenset[tuple[str, int]] = frozenset()


@dataclass
class Request:
    user: User
    args: tuple[str, ...]  # the groups captured by the route pattern
    query: dict[str, str]
    body: dict
    state: State


SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE, role TEXT, token TEXT);
CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT);
"""


def seed_db(admin_token: str) -> sqlite3.Connection:
    """A fresh in-memory database on every start, so every run begins from the same state."""
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    db.executemany(
        "INSERT INTO users (name, role, token) VALUES (?, ?, ?)",
        [
            ("alice", "user", "alice-token"),
            ("bob", "user", "bob-token"),
            ("admin", "admin", admin_token),
        ],
    )
    db.executemany(
        "INSERT INTO notes (owner, title, body) VALUES (?, ?, ?)",
        [
            ("alice", "Shopping list", "milk, rice, tea"),
            ("alice", "Sprint goals", "ship the export feature"),
            ("bob", "Door code", "bob-private: the door code is 4417"),
            ("admin", "Rotation", "admin-private: rotate the signing key on Friday"),
        ],
    )
    db.commit()
    return db


def rows_json(rows: list[sqlite3.Row]) -> list[dict]:
    return [dict(row) for row in rows]


def insert_note(db: sqlite3.Connection, owner: str, title: str, body: str) -> int:
    cur = db.execute(
        "INSERT INTO notes (owner, title, body) VALUES (?, ?, ?)", (owner, title, body)
    )
    db.commit()
    return int(cur.lastrowid)


def make_handler(app: ModuleType, state: State) -> type[BaseHTTPRequestHandler]:
    """Build the request handler for one build of the app (vulnerable.py or fixed.py)."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "NotesLab/1.0"

        def log_message(self, *args) -> None:  # keep the terminal quiet
            pass

        def do_GET(self) -> None:
            self._answer("GET")

        def do_POST(self) -> None:
            self._answer("POST")

        def _answer(self, method: str) -> None:
            try:
                status, payload = self._dispatch(method)
            except ApiError as err:
                status, payload = err.status, {"error": err.message}
            except Exception as err:  # noqa: BLE001  a bug in a handler: say what broke
                status = 500
                payload = {"error": "internal error", "detail": f"{type(err).__name__}: {err}"}
            data = json.dumps(payload).encode() + b"\n"
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _dispatch(self, method: str) -> tuple[int, dict]:
            parts = urlsplit(self.path)
            body = self._body()
            for candidate in app.ROUTES:
                match = candidate.pattern.fullmatch(parts.path)
                if candidate.method != method or not match:
                    continue
                user = self._user()
                if user is None:
                    raise ApiError(401, "send the header 'Authorization: Bearer <token>'")
                if not app.allowed(user, candidate.handler.__name__):
                    raise ApiError(403, "forbidden")
                query = {key: values[0] for key, values in parse_qs(parts.query).items()}
                return candidate.handler(Request(user, match.groups(), query, body, state))
            raise ApiError(404, "no such route")

        def _user(self) -> User | None:
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            if scheme != "Bearer" or not token:
                return None
            row = state.db.execute(
                "SELECT name, role FROM users WHERE token = ?", (token,)
            ).fetchone()
            return User(row["name"], row["role"]) if row else None

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length == 0:
                return {}
            if length > MAX_BODY:
                raise ApiError(413, "body too large")
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                raise ApiError(400, "the body must be JSON") from None
            if not isinstance(body, dict):
                raise ApiError(400, "the body must be a JSON object")
            return body

    return Handler


@dataclass
class Lab:
    """The app plus the two stub servers it talks to, all on loopback."""

    app: HTTPServer
    metadata: HTTPServer
    feed: HTTPServer
    state: State

    @staticmethod
    def _url(server: HTTPServer) -> str:
        return f"http://{HOST}:{server.server_address[1]}"

    @property
    def url(self) -> str:
        return self._url(self.app)

    @property
    def metadata_url(self) -> str:
        return self._url(self.metadata)

    @property
    def feed_url(self) -> str:
        return self._url(self.feed)

    def close(self) -> None:
        for server in (self.app, self.metadata, self.feed):
            server.shutdown()
            server.server_close()
        self.state.db.close()
        shutil.rmtree(self.state.export_dir, ignore_errors=True)


def start_lab(app: ModuleType, port: int = 0, metadata_port: int = 0, feed_port: int = 0) -> Lab:
    """Start one build of the app and both stubs in background threads. Port 0 = any free."""
    metadata = HTTPServer((HOST, metadata_port), stubs.MetadataStub)
    feed = HTTPServer((HOST, feed_port), stubs.FeedStub)
    feed_origin = (HOST, feed.server_address[1])
    admin_token = secrets.token_hex(8)
    state = State(
        db=seed_db(admin_token),
        export_dir=Path(tempfile.mkdtemp(prefix="notes-lab-")),
        admin_token=admin_token,
        import_allow_list=frozenset({feed_origin}),
        loopback_standins=frozenset({feed_origin}),
    )
    server = HTTPServer((HOST, port), make_handler(app, state))
    for each in (server, metadata, feed):
        threading.Thread(target=each.serve_forever, args=(0.05,), daemon=True).start()
    return Lab(server, metadata, feed, state)


def main(app: ModuleType) -> None:
    """Entry point shared by `python -m notesapi.vulnerable` and `python -m notesapi.fixed`."""
    parser = argparse.ArgumentParser(description=app.__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8020)
    parser.add_argument("--metadata-port", type=int, default=8021)
    parser.add_argument("--feed-port", type=int, default=8022)
    args = parser.parse_args()
    try:
        lab = start_lab(app, args.port, args.metadata_port, args.feed_port)
    except OSError as err:
        raise SystemExit(f"could not start: {err}. Is another build still running?") from None
    print(f"notes API ({app.BUILD}) on {lab.url}")
    print(f"metadata stub, stands in for an internal service, on {lab.metadata_url}")
    print(f"feed stub, stands in for an allowed public site, on {lab.feed_url}")
    print("users: alice (token alice-token), bob (token bob-token), admin")
    print(f"admin token, new on every start, lab only: {lab.state.admin_token}")
    print("Ctrl+C to stop.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        lab.close()
