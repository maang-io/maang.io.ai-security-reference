"""What each mistake gives to someone who does not hold the key. Toy data, local calls only.

None of these functions takes a key. Each works from what an outsider can see: ciphertexts,
or the answers of a check.
"""

from __future__ import annotations

from collections.abc import Callable

GCM_TAG_BYTES = 16


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


# -- mistake 1: nonce reuse --


def xor_of_plaintexts(ciphertext_1: bytes, ciphertext_2: bytes) -> bytes:
    """Under one key and one nonce both messages met the same keystream, so it cancels."""
    return xor(ciphertext_1[:-GCM_TAG_BYTES], ciphertext_2[:-GCM_TAG_BYTES])


def read_second_message(ciphertext_1: bytes, plaintext_1: bytes, ciphertext_2: bytes) -> bytes:
    """Knowing one plaintext, read the other (as far as the known one reaches)."""
    return xor(xor_of_plaintexts(ciphertext_1, ciphertext_2), plaintext_1)


# -- mistake 2: no authentication --


def rewrite_field(message: bytes, offset: int, old: bytes, new: bytes) -> bytes:
    """Change `old` to `new` at `offset` of the plaintext by editing the ciphertext.

    `offset` is the position in `message`, so it includes the nonce that comes first.
    """
    if len(old) != len(new):
        raise ValueError("old and new must have the same length")
    edited = bytearray(message)
    for i, (a, b) in enumerate(zip(old, new, strict=True)):
        edited[offset + i] ^= a ^ b
    return bytes(edited)


# -- mistake 3: a comparison that leaks how far it got --


def guess_tag(
    check: Callable[[bytes], tuple[bool, int]], tag_bytes: int = 32
) -> tuple[bytes | None, int]:
    """Find a tag the check accepts, using only (accepted, bytes compared) from each try.

    For each position it tries all 256 values and keeps the one the check compared furthest.
    If every value gives the same count there is nothing to learn, and it gives up: guessing
    a 32-byte tag blind is not possible. Returns (tag or None, number of tries).
    """
    guess = bytearray(tag_bytes)
    tries = 0
    for position in range(tag_bytes):
        counts = []
        for value in range(256):
            guess[position] = value
            tries += 1
            accepted, compared = check(bytes(guess))
            if accepted:
                return bytes(guess), tries
            counts.append(compared)
        if len(set(counts)) == 1:
            return None, tries  # the count is the same for every value: no signal
        guess[position] = counts.index(max(counts))  # the check went past this byte
    return None, tries
