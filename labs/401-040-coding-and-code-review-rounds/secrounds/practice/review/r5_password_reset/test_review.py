"""Review sample 5: this code is fine. The tests show the properties that make it so."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timedelta

from secrounds.practice.review.r5_password_reset import sample

NOW = datetime(2026, 3, 1, 12, 0, 0)
OLD_HASH = "placeholder-for-the-old-password-hash"
NEW_PASSWORD = "not-a-real-password-2"  # an obviously fake value for the tests


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(sample.SCHEMA)
    db.execute("INSERT INTO users VALUES (1, 'ada@shop.example', ?)", (OLD_HASH,))
    db.execute("INSERT INTO users VALUES (2, 'bo@shop.example', ?)", (OLD_HASH,))
    db.commit()
    return db


def request_token(db: sqlite3.Connection, email: str, now: datetime = NOW) -> str:
    """Ask for a reset and read the token from the link in the queued email."""
    sample.request_reset(db, email, now=now)
    body = db.execute("SELECT body FROM outbox ORDER BY rowid DESC LIMIT 1").fetchone()[0]
    return body.rsplit("token=", 1)[1]


def password_hash(db: sqlite3.Connection, user_id: int) -> str:
    return db.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()[0]


def test_a_reset_sets_a_new_scrypt_hash_for_that_user_only():
    db = make_db()
    token = request_token(db, "ada@shop.example")
    assert sample.complete_reset(db, token, NEW_PASSWORD, now=NOW + timedelta(minutes=5)) is True
    assert password_hash(db, 1).startswith("scrypt$131072$8$1$")
    assert password_hash(db, 2) == OLD_HASH


def test_the_reset_token_is_single_use():
    db = make_db()
    token = request_token(db, "ada@shop.example")
    assert sample.complete_reset(db, token, NEW_PASSWORD, now=NOW) is True
    first = password_hash(db, 1)
    assert sample.complete_reset(db, token, "another-fake-password", now=NOW) is False
    assert password_hash(db, 1) == first


def test_a_short_new_password_is_refused_and_does_not_use_up_the_token():
    db = make_db()
    token = request_token(db, "ada@shop.example")
    for short in ("", "x" * (sample.MIN_PASSWORD_LENGTH - 1)):
        assert sample.complete_reset(db, token, short, now=NOW) is False
    assert password_hash(db, 1) == OLD_HASH
    assert db.execute("SELECT used FROM reset_tokens").fetchall() == [(0,)]
    assert sample.complete_reset(db, token, "x" * sample.MIN_PASSWORD_LENGTH, now=NOW) is True


def test_an_expired_token_is_refused():
    db = make_db()
    token = request_token(db, "ada@shop.example")
    assert sample.complete_reset(db, token, NEW_PASSWORD, now=NOW + timedelta(minutes=30)) is False
    assert password_hash(db, 1) == OLD_HASH


def test_an_unknown_token_is_refused():
    db = make_db()
    request_token(db, "ada@shop.example")
    assert sample.complete_reset(db, "not-a-token", NEW_PASSWORD, now=NOW) is False
    assert password_hash(db, 1) == OLD_HASH


def test_an_unknown_email_gives_the_same_response_and_sends_nothing():
    db = make_db()
    known = sample.request_reset(db, "ada@shop.example", now=NOW)
    unknown = sample.request_reset(db, "nobody@shop.example", now=NOW)
    assert known == unknown == sample.GENERIC_RESPONSE
    assert db.execute("SELECT recipient FROM outbox").fetchall() == [("ada@shop.example",)]


def test_only_the_digest_of_the_token_is_stored():
    db = make_db()
    token = request_token(db, "ada@shop.example")
    stored = [row[0] for row in db.execute("SELECT token_digest FROM reset_tokens")]
    assert stored == [hashlib.sha256(token.encode()).hexdigest()]
    assert token not in stored


def test_the_link_is_built_from_the_configured_base_url():
    db = make_db()
    sample.request_reset(db, "ada@shop.example", now=NOW)
    body = db.execute("SELECT body FROM outbox").fetchone()[0]
    assert f"{sample.BASE_URL}/reset?token=" in body


def test_a_completed_reset_removes_the_users_other_tokens():
    db = make_db()
    older = request_token(db, "ada@shop.example")
    newer = request_token(db, "ada@shop.example", NOW + timedelta(minutes=1))
    assert sample.complete_reset(db, newer, NEW_PASSWORD, now=NOW + timedelta(minutes=2)) is True
    later = NOW + timedelta(minutes=3)
    assert sample.complete_reset(db, older, "another-fake-password", now=later) is False
