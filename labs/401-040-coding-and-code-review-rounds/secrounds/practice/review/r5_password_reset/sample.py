"""Password reset by an emailed link."""

import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timedelta

BASE_URL = "https://accounts.shop.example"
TOKEN_LIFETIME = timedelta(minutes=30)
GENERIC_RESPONSE = "If that address has an account, we have sent it a reset link."
MIN_PASSWORD_LENGTH = 10
# scrypt cost settings. They need 128 MiB, so the call must raise hashlib's default limit.
SCRYPT = {"n": 2**17, "r": 8, "p": 1}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reset_tokens (
    token_digest TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS outbox (recipient TEXT NOT NULL, body TEXT NOT NULL);
"""


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode(), salt=salt, maxmem=2**28, **SCRYPT)
    return f"scrypt${SCRYPT['n']}${SCRYPT['r']}${SCRYPT['p']}${salt.hex()}${derived.hex()}"


def request_reset(db: sqlite3.Connection, email: str, *, now: datetime) -> str:
    """Queue a reset email if the address has an account. The reply is always the same."""
    row = db.execute(
        "SELECT id, email FROM users WHERE email = ?", (email.strip().lower(),)
    ).fetchone()
    if row is not None:
        user_id, address = row
        token = secrets.token_urlsafe(32)
        link = f"{BASE_URL}/reset?token={token}"
        with db:
            db.execute(
                "INSERT INTO reset_tokens (token_digest, user_id, expires_at) VALUES (?, ?, ?)",
                (_digest(token), user_id, (now + TOKEN_LIFETIME).isoformat()),
            )
            db.execute(
                "INSERT INTO outbox (recipient, body) VALUES (?, ?)",
                (address, f"Use this link within 30 minutes to set a new password: {link}"),
            )
    return GENERIC_RESPONSE


def complete_reset(db: sqlite3.Connection, token: str, new_password: str, *, now: datetime) -> bool:
    """Set a new password if it is long enough and the token is known, unused and not expired."""
    digest = _digest(token)
    row = db.execute(
        "SELECT token_digest, user_id, expires_at FROM reset_tokens WHERE token_digest = ?",
        (digest,),
    ).fetchone()
    if row is None or not hmac.compare_digest(row[0], digest):
        return False
    _, user_id, expires_at = row
    if now >= datetime.fromisoformat(expires_at) or len(new_password) < MIN_PASSWORD_LENGTH:
        return False
    new_hash = _hash_password(new_password)
    with db:
        claimed = db.execute(
            "UPDATE reset_tokens SET used = 1 WHERE token_digest = ? AND used = 0", (digest,)
        )
        if claimed.rowcount != 1:
            return False
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
        db.execute("DELETE FROM reset_tokens WHERE user_id = ? AND used = 0", (user_id,))
    return True
