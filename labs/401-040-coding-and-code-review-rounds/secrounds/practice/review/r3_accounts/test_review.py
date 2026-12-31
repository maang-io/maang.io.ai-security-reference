"""Review sample 3: the properties a reviewer should ask for, checked on both versions."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3

import pytest

from secrounds.practice.review.r3_accounts import fixed, sample

BOTH = [fixed, sample]
FIXED_ONLY = [
    fixed,
    pytest.param(sample, marks=pytest.mark.xfail(strict=True, reason="the sample has this flaw")),
]

PASSWORD = "not-a-real-password-1"  # an obviously fake value for the tests
FAKE_TOKEN = "fake-service-token-for-tests"


def make_db(module) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(module.SCHEMA)
    return db


def stored_hash(db: sqlite3.Connection, email: str) -> str:
    return db.execute("SELECT password_hash FROM users WHERE email = ?", (email,)).fetchone()[0]


@pytest.mark.parametrize("module", BOTH)
def test_register_then_login(module):
    db = make_db(module)
    module.register(db, " Ada@Shop.example ", PASSWORD)
    assert module.login(db, "ada@shop.example", PASSWORD) is True


@pytest.mark.parametrize("module", BOTH)
def test_unknown_email_and_wrong_password_give_the_same_result(module):
    db = make_db(module)
    module.register(db, "ada@shop.example", PASSWORD)
    assert module.login(db, "ada@shop.example", "the-wrong-password") is False
    assert module.login(db, "nobody@shop.example", PASSWORD) is False


@pytest.mark.parametrize("module", BOTH)
def test_register_refuses_a_short_password_and_a_taken_email(module):
    db = make_db(module)
    with pytest.raises(ValueError):
        module.register(db, "ada@shop.example", "short")
    module.register(db, "ada@shop.example", PASSWORD)
    with pytest.raises(ValueError):
        module.register(db, "ada@shop.example", PASSWORD)


@pytest.mark.parametrize("module", BOTH)
def test_the_service_token_check_accepts_the_right_token_only(module, monkeypatch):
    monkeypatch.setenv("BILLING_SERVICE_TOKEN", FAKE_TOKEN)
    assert module.check_service_token(FAKE_TOKEN) is True
    assert module.check_service_token(FAKE_TOKEN + "x") is False
    assert module.check_service_token("") is False


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_the_stored_password_field_is_not_the_bare_sha256_of_the_password(module):
    db = make_db(module)
    module.register(db, "ada@shop.example", PASSWORD)
    assert stored_hash(db, "ada@shop.example") != hashlib.sha256(PASSWORD.encode()).hexdigest()


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_two_users_with_the_same_password_get_different_stored_values(module):
    """A salt for each user means equal passwords do not show as equal rows."""
    db = make_db(module)
    module.register(db, "ada@shop.example", PASSWORD)
    module.register(db, "bo@shop.example", PASSWORD)
    assert stored_hash(db, "ada@shop.example") != stored_hash(db, "bo@shop.example")


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_the_service_token_is_compared_in_constant_time(module, monkeypatch):
    """The comparison must go through ``hmac.compare_digest``, not ``==``."""
    monkeypatch.setenv("BILLING_SERVICE_TOKEN", FAKE_TOKEN)
    real = hmac.compare_digest
    calls: list[tuple[object, object]] = []

    def recording(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", recording)
    assert module.check_service_token(FAKE_TOKEN) is True
    assert len(calls) == 1
