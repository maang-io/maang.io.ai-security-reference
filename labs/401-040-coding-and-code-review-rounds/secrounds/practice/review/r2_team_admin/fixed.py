"""Team membership: list, invite, remove and change role. The actor comes from the session."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

ROLES = ("admin", "member")

SCHEMA = """
CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY,
    team_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    UNIQUE (team_id, email)
);
"""


@dataclass(frozen=True)
class Member:
    id: int
    team_id: int
    email: str
    role: str


def _require_admin(actor: Member) -> None:
    if actor.role != "admin":
        raise PermissionError("only a team admin can do this")


def _get_member(db: sqlite3.Connection, actor: Member, member_id: int) -> Member:
    """Load a member of the actor's own team, or raise ``LookupError``."""
    row = db.execute(
        "SELECT id, team_id, email, role FROM members WHERE id = ? AND team_id = ?",
        (member_id, actor.team_id),
    ).fetchone()
    if row is None:
        raise LookupError("no such member in this team")
    return Member(*row)


def list_members(db: sqlite3.Connection, actor: Member) -> list[Member]:
    """Return every member of the actor's team."""
    rows = db.execute(
        "SELECT id, team_id, email, role FROM members WHERE team_id = ? ORDER BY email",
        (actor.team_id,),
    ).fetchall()
    return [Member(*row) for row in rows]


def invite_member(db: sqlite3.Connection, actor: Member, email: str) -> Member:
    """Add a new member to the actor's team with the ``member`` role."""
    _require_admin(actor)
    with db:
        cursor = db.execute(
            "INSERT INTO members (team_id, email, role) VALUES (?, ?, 'member')",
            (actor.team_id, email.strip().lower()),
        )
    return _get_member(db, actor, cursor.lastrowid)


def remove_member(db: sqlite3.Connection, actor: Member, member_id: int) -> None:
    """Remove a member from the actor's team."""
    _require_admin(actor)
    member = _get_member(db, actor, member_id)
    with db:
        db.execute("DELETE FROM members WHERE id = ? AND team_id = ?", (member.id, actor.team_id))


def change_role(db: sqlite3.Connection, actor: Member, member_id: int, role: str) -> Member:
    """Set a member's role and return the updated member."""
    _require_admin(actor)
    if role not in ROLES:
        raise ValueError(f"unknown role: {role!r}")
    member = _get_member(db, actor, member_id)
    with db:
        db.execute("UPDATE members SET role = ? WHERE id = ?", (role, member.id))
    return _get_member(db, actor, member_id)
