"""Storing a password: a bare hash against a key derivation function made for passwords.

uv run python -m cryptolab.passwords
"""

from __future__ import annotations

import base64
import hashlib
import os
import time

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# scrypt cost settings: N (CPU and memory cost), r (block size), p (parallelism).
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def bare_hash(password: str) -> str:
    """WRONG for passwords: fast, and the same password always gives the same value."""
    return hashlib.sha256(password.encode()).hexdigest()


def hash_password(password: str, n: int = SCRYPT_N) -> str:
    """A random salt per password, and a function that is slow and memory-hard on purpose."""
    salt = os.urandom(16)
    derived = Scrypt(salt=salt, length=32, n=n, r=SCRYPT_R, p=SCRYPT_P).derive(password.encode())
    return f"scrypt${n}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(derived)}"


def check_password(password: str, stored: str) -> bool:
    _, n, r, p, salt, derived = stored.split("$")
    kdf = Scrypt(salt=base64.b64decode(salt), length=32, n=int(n), r=int(r), p=int(p))
    try:
        kdf.verify(password.encode(), base64.b64decode(derived))  # constant-time compare
    except InvalidKey:
        return False
    return True


def main() -> int:
    password = "correct horse battery staple"
    print("two users choose the same password")
    print()
    print("bare SHA-256")
    print(f"  alice: {bare_hash(password)[:40]}...")
    print(f"  bob:   {bare_hash(password)[:40]}...")
    print(f"  same stored value: {bare_hash(password) == bare_hash(password)}")
    print()
    alice, bob = hash_password(password), hash_password(password)
    print(f"scrypt (N=2^17, r={SCRYPT_R}, p={SCRYPT_P}), a random 16-byte salt each")
    print(f"  alice: {alice[:52]}...")
    print(f"  bob:   {bob[:52]}...")
    print(f"  same stored value: {alice == bob}")
    print(f"  right password accepted: {check_password(password, alice)}")
    print(f"  wrong password accepted: {check_password('correct horse', alice)}")
    print()

    rounds = 200_000
    start = time.perf_counter()
    for i in range(rounds):
        hashlib.sha256(b"guess-%d" % i).digest()
    sha_seconds = (time.perf_counter() - start) / rounds
    start = time.perf_counter()
    check_password("guess", alice)
    scrypt_seconds = time.perf_counter() - start
    print("cost of one guess on this machine, one core (your numbers will differ)")
    print(f"  bare SHA-256: {sha_seconds * 1e6:.2f} microseconds")
    print(f"  scrypt:       {scrypt_seconds * 1e3:.0f} milliseconds, and 128 MiB of memory")
    print(f"  ratio:        about {scrypt_seconds / sha_seconds:,.0f} to 1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
