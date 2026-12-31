"""Accounts: registration, login, and the token check for internal service calls."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3

MIN_PASSWORD_LENGTH = 10

# scrypt cost settings: N (CPU and memory cost), r (block size), p (parallelism).
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
# These settings need 128 MiB, which is more than hashlib's default limit of 32 MiB.
SCRYPT_MAXMEM = 2**28

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    email TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL
);
"""


def _normalise(email: str) -> str:
    return email.strip().lower()


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32
    )


def _hash_password(password: str) -> str:
    """Return ``scrypt$N$r$p$salt$hash``: the settings and the salt travel with the hash."""
    salt = secrets.token_bytes(16)
    derived = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, hash_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        derived = _scrypt(password, bytes.fromhex(salt_hex), int(n), int(r), int(p))
        return hmac.compare_digest(derived, bytes.fromhex(hash_hex))
    except ValueError:
        return False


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
    return _verify_password(password, row[0])


def check_service_token(presented: str) -> bool:
    """Check the ``X-Service-Token`` header that the billing service sends with each call."""
    expected = os.environ["BILLING_SERVICE_TOKEN"]
    if not expected:
        raise RuntimeError("BILLING_SERVICE_TOKEN is set but empty")
    if not isinstance(presented, str) or not presented:
        return False
    return hmac.compare_digest(presented.encode(), expected.encode())
