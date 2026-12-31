"""MISTAKE 1 (wrong on purpose): one nonce for every message under the same key.

The nonce is random, which looks safe. It is created once, when the module loads, and
then used for every message. AES-GCM needs a nonce that is never used twice under one key.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE = os.urandom(12)  # the mistake: chosen once, reused for every message


def encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext with tag)."""
    return NONCE, AESGCM(key).encrypt(NONCE, plaintext, None)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, None)
