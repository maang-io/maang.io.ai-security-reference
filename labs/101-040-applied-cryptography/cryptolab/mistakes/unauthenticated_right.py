"""MISTAKE 2, corrected: authenticated encryption.

AES-GCM adds a 16-byte tag computed over the ciphertext. Decryption checks the tag first
and raises `InvalidTag` if a single bit of the nonce, the ciphertext or the tag changed.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Return nonce + ciphertext + tag."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(key: bytes, message: bytes) -> bytes:
    nonce, ciphertext = message[:12], message[12:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)  # raises InvalidTag if altered
