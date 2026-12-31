"""Review sample 2: the properties a reviewer should ask for, checked on both versions."""

from __future__ import annotations

import sqlite3

import pytest

from secrounds.practice.review.r2_team_admin import fixed, sample

BOTH = [fixed, sample]
FIXED_ONLY = [
    fixed,
    pytest.param(sample, marks=pytest.mark.xfail(strict=True, reason="the sample has this flaw")),
]

ROWS = [
    # id, team_id, email, role
    (1, 100, "ada@team-a.example", "admin"),
    (2, 100, "bo@team-a.example", "member"),
    (3, 100, "cy@team-a.example", "member"),
    (4, 200, "dee@team-b.example", "admin"),
]


def make_db(module) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(module.SCHEMA)
    db.executemany("INSERT INTO members VALUES (?, ?, ?, ?)", ROWS)
    return db


def actor(module, member_id: int):
    return module.Member(*next(row for row in ROWS if row[0] == member_id))


def ids(module, db, member_id: int) -> list[int]:
    return sorted(m.id for m in module.list_members(db, actor(module, member_id)))


@pytest.mark.parametrize("module", BOTH)
def test_a_member_sees_only_their_own_team(module):
    db = make_db(module)
    assert ids(module, db, 2) == [1, 2, 3]
    assert ids(module, db, 4) == [4]


@pytest.mark.parametrize("module", BOTH)
def test_an_admin_can_invite_change_a_role_and_remove(module):
    db = make_db(module)
    admin = actor(module, 1)
    invited = module.invite_member(db, admin, " Eve@Team-A.example ")
    assert (invited.team_id, invited.email, invited.role) == (100, "eve@team-a.example", "member")
    assert module.change_role(db, admin, 2, "admin").role == "admin"
    module.remove_member(db, admin, 3)
    assert ids(module, db, 1) == [1, 2, invited.id]


@pytest.mark.parametrize("module", BOTH)
def test_a_member_who_is_not_an_admin_cannot_invite_or_change_a_role(module):
    db = make_db(module)
    with pytest.raises(PermissionError):
        module.invite_member(db, actor(module, 2), "eve@team-a.example")
    with pytest.raises(PermissionError):
        module.change_role(db, actor(module, 2), 2, "admin")


@pytest.mark.parametrize("module", BOTH)
def test_an_admin_cannot_reach_a_member_of_another_team(module):
    """The object-level check is present in both versions."""
    db = make_db(module)
    with pytest.raises(LookupError):
        module.remove_member(db, actor(module, 1), 4)
    with pytest.raises(LookupError):
        module.change_role(db, actor(module, 1), 4, "member")
    assert ids(module, db, 4) == [4]


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_member_who_is_not_an_admin_cannot_remove_a_member(module):
    db = make_db(module)
    with pytest.raises(PermissionError):
        module.remove_member(db, actor(module, 2), 3)
    assert ids(module, db, 1) == [1, 2, 3]


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_member_who_is_not_an_admin_cannot_remove_an_admin(module):
    db = make_db(module)
    with pytest.raises(PermissionError):
        module.remove_member(db, actor(module, 2), 1)
    assert ids(module, db, 1) == [1, 2, 3]
