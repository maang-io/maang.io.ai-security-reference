"""MISTAKE 1, corrected: a new random 96-bit nonce for every message.

The nonce is not secret. It is stored next to the ciphertext. It only has to be different
for every message encrypted under the same key.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext with tag)."""
    nonce = os.urandom(12)  # new for every call
    return nonce, AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, None)
