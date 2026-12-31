"""Attachment download for the helpdesk."""

from __future__ import annotations

import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

MAX_IDS = 50

SCHEMA = """
CREATE TABLE IF NOT EXISTS tickets (id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY,
    ticket_id INTEGER NOT NULL REFERENCES tickets (id),
    display_name TEXT NOT NULL,
    stored_name TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class User:
    id: int
    org_id: int


@dataclass(frozen=True)
class Attachment:
    id: int
    ticket_id: int
    display_name: str
    stored_name: str


def get_attachments(
    db: sqlite3.Connection, user: User, ticket_id: int, attachment_ids: list[int]
) -> list[Attachment]:
    """Return the requested attachments of one ticket in the user's organisation."""
    ids = list(dict.fromkeys(attachment_ids))
    if not ids or len(ids) > MAX_IDS:
        raise ValueError(f"ask for between 1 and {MAX_IDS} attachments")
    ticket = db.execute(
        "SELECT id FROM tickets WHERE id = ? AND org_id = ?", (ticket_id, user.org_id)
    ).fetchone()
    if ticket is None:
        raise LookupError("ticket not found")
    placeholders = ",".join("?" * len(ids))
    rows = db.execute(
        f"SELECT id, ticket_id, display_name, stored_name FROM attachments "
        f"WHERE ticket_id = ? AND id IN ({placeholders}) ORDER BY id",
        (ticket_id, *ids),
    ).fetchall()
    return [Attachment(*row) for row in rows]


def open_attachment(base_dir: Path, stored_name: str) -> BinaryIO:
    """Open an attachment for reading. ``stored_name`` is the value from the database row."""
    base = Path(os.path.realpath(base_dir))
    target = Path(os.path.realpath(base / stored_name))
    if not target.is_relative_to(base) or not target.is_file():
        raise LookupError("attachment not found")
    return target.open("rb")
