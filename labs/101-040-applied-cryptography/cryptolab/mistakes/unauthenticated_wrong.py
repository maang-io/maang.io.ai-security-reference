"""MISTAKE 2 (wrong on purpose): encryption with no integrity check.

AES in counter mode (CTR) hides the plaintext and nothing else. Decryption accepts any
bytes. Whoever can change the ciphertext can change the plaintext, without the key.
The nonce here is new for every message, so this file does not also make mistake 1.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Return nonce + ciphertext. There is no tag."""
    nonce = os.urandom(16)
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return nonce + encryptor.update(plaintext) + encryptor.finalize()


def decrypt(key: bytes, message: bytes) -> bytes:
    nonce, ciphertext = message[:16], message[16:]
    decryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()  # the mistake: nothing is checked
