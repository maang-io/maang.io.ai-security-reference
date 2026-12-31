"""Issue and verify bearer tokens of the form "<id>.<secret>", with expiry and revocation."""

import hashlib
import hmac
import math
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

MAX_TOKEN_LENGTH = 512
# Compared against when the id is unknown, so that path does the same work as a known id.
_DUMMY_DIGEST = hashlib.sha256(b"token_check: no such token id").digest()


@dataclass(frozen=True)
class _Record:
    """What the store keeps for one token. It holds a digest of the secret, never the secret."""

    subject: str
    secret_digest: bytes
    expires_at: float


class TokenStore:
    """An in-memory token store. `_records` maps token id -> `_Record` (documented for tests)."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._records: dict[str, _Record] = {}

    def issue(self, subject: str, ttl_seconds: float) -> str:
        """Create a token for `subject`. This return value is the only copy of the secret."""
        # isfinite refuses infinity (a token that never expires) and NaN.
        if not (math.isfinite(ttl_seconds) and ttl_seconds > 0):
            raise ValueError("ttl_seconds must be a finite number greater than zero")
        # `secrets`, not `random`: these values must be impossible to predict.
        token_id = secrets.token_urlsafe(16)
        secret = secrets.token_urlsafe(32)
        # Store only a digest. Someone who reads the store cannot use what they find.
        digest = hashlib.sha256(secret.encode("ascii")).digest()
        self._records[token_id] = _Record(subject, digest, self._clock() + ttl_seconds)
        return f"{token_id}.{secret}"

    def verify(self, token: str) -> str | None:
        """Return the subject for a valid token. Return None for every kind of failure."""
        # Shape checks. The length cap comes first, so a huge input is never hashed.
        if not isinstance(token, str) or len(token) > MAX_TOKEN_LENGTH or not token.isascii():
            return None
        token_id, dot, secret = token.partition(".")
        if not dot or not token_id or not secret:
            return None
        # The id is a lookup key and is not secret. The secret is never used as a key:
        # a dict lookup or `==` can stop at the first different character.
        record = self._records.get(token_id)
        expected = record.secret_digest if record is not None else _DUMMY_DIGEST
        presented = hashlib.sha256(secret.encode("ascii")).digest()
        # compare_digest takes the same time wherever the first difference is.
        matches = hmac.compare_digest(presented, expected)
        # `>=`: at the exact expiry time the token is already expired.
        if record is None or not matches or self._clock() >= record.expires_at:
            return None  # One answer for unknown, wrong, expired and revoked.
        return record.subject

    def revoke(self, token_id: str) -> None:
        """Forget a token id. Revoking an unknown id is not an error."""
        self._records.pop(token_id, None)
