"""MISTAKE 3, corrected: a MAC checked with `hmac.compare_digest`.

`hmac.compare_digest` is built so that its running time does not depend on where the two
values differ. `verify_counted` models that with a loop that always reads every byte.
"""

from __future__ import annotations

import hashlib
import hmac


def tag_for(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def verify(key: bytes, message: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(tag_for(key, message), tag)


def full_scan_equal(expected: bytes, given: bytes) -> tuple[bool, int]:
    """Compare every byte, whatever the result. Return (equal, bytes compared)."""
    if len(expected) != len(given):
        return False, 0
    difference = 0
    compared = 0
    for a, b in zip(expected, given, strict=True):
        compared += 1
        difference |= a ^ b  # no early exit
    return difference == 0, compared


def verify_counted(key: bytes, message: bytes, tag: bytes) -> tuple[bool, int]:
    return full_scan_equal(tag_for(key, message), tag)
