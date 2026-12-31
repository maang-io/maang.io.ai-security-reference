"""MISTAKE 3 (wrong on purpose): a MAC checked with `==`.

`==` on bytes may stop at the first byte that differs. A caller who can measure how long
the check takes can learn how many leading bytes of their guess were right.

Time is hard to show in a test, so `verify_counted` makes the same decision with an
explicit loop and counts the bytes it compared. The count stands in for the time.
"""

from __future__ import annotations

import hashlib
import hmac


def tag_for(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def verify(key: bytes, message: bytes, tag: bytes) -> bool:
    return tag_for(key, message) == tag  # the mistake


def early_exit_equal(expected: bytes, given: bytes) -> tuple[bool, int]:
    """Compare the way a plain equality check does. Return (equal, bytes compared)."""
    if len(expected) != len(given):
        return False, 0
    compared = 0
    for a, b in zip(expected, given, strict=True):
        compared += 1
        if a != b:
            return False, compared  # stops at the first difference
    return True, compared


def verify_counted(key: bytes, message: bytes, tag: bytes) -> tuple[bool, int]:
    return early_exit_equal(tag_for(key, message), tag)
