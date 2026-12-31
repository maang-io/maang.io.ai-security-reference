"""Report exports for a team analytics product: write a report to a file, then bundle files."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
from dataclasses import dataclass

EXPORT_DIR = "/var/lib/reports/exports"
FORMATS = ("csv", "json")

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY, team_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exports (
    id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
    path TEXT NOT NULL, checksum TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class User:
    id: int
    team_id: int


def list_reports(db: sqlite3.Connection, user: User) -> list[tuple[int, str]]:
    """The reports that belong to the user's team."""
    rows = db.execute("SELECT id, title FROM reports WHERE team_id = ?", (user.team_id,))
    return [(row[0], row[1]) for row in rows]


def _render(title: str, body: str, fmt: str) -> str:
    if fmt == "json":
        return json.dumps({"title": title, "rows": body.splitlines()})
    return title + "\n" + body


def create_export(db: sqlite3.Connection, user: User, report_id: int, fmt: str = "csv") -> dict:
    """Write one report to a file in the export folder and record it."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown format: {fmt}")
    row = db.execute("SELECT id, title, body FROM reports WHERE id = ?", (report_id,)).fetchone()
    if row is None:
        raise LookupError("report not found")
    path = os.path.join(EXPORT_DIR, f"report-{row[0]}-{user.id}.{fmt}")
    content = _render(row[1], row[2], fmt)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    checksum = hashlib.sha256(content.encode()).hexdigest()
    with db:
        db.execute(
            "INSERT INTO exports (report_id, user_id, path, checksum) VALUES (?, ?, ?, ?)",
            (row[0], user.id, path, checksum),
        )
    return {"path": path, "checksum": checksum}


def archive_exports(db: sqlite3.Connection, user: User, label: str) -> str:
    """Bundle all of the user's exports into one archive. The user chooses the label."""
    rows = db.execute("SELECT path FROM exports WHERE user_id = ?", (user.id,)).fetchall()
    if not rows:
        raise LookupError("nothing to archive")
    archive = os.path.join(EXPORT_DIR, f"{user.id}-{label}.tar.gz")
    files = " ".join(row[0] for row in rows)
    subprocess.run(f"tar -czf {archive} {files}", shell=True, check=True)
    return archive
