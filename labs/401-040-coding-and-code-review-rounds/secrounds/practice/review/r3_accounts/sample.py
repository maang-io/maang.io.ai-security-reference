"""Accounts: registration, login, and the token check for internal service calls."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3

MIN_PASSWORD_LENGTH = 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    email TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL
);
"""


def _normalise(email: str) -> str:
    return email.strip().lower()


def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def register(db: sqlite3.Connection, email: str, password: str) -> None:
    """Create an account. Raises ``ValueError`` for a short password or a taken email."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    try:
        with db:
            db.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (_normalise(email), _hash_password(password)),
            )
    except sqlite3.IntegrityError:
        raise ValueError("that email is already registered") from None


def login(db: sqlite3.Connection, email: str, password: str) -> bool:
    """Return True when the email and password match an account."""
    row = db.execute(
        "SELECT password_hash FROM users WHERE email = ?", (_normalise(email),)
    ).fetchone()
    if row is None:
        return False
    return hmac.compare_digest(row[0], _hash_password(password))


def check_service_token(presented: str) -> bool:
    """Check the ``X-Service-Token`` header that the billing service sends with each call."""
    return presented == os.environ["BILLING_SERVICE_TOKEN"]
