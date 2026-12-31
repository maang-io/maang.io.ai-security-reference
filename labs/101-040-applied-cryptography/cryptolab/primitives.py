"""A hash, a MAC and a signature on the same message: who can make each, who can check it.

uv run python -m cryptolab.primitives
"""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MESSAGE = b"deploy build 4127 to production"
CHANGED = b"deploy build 6666 to production"


def digest(message: bytes) -> bytes:
    """Hash: no key. Anyone can compute it, so it detects accidents, not attackers."""
    return hashlib.sha256(message).digest()


def mac(key: bytes, message: bytes) -> bytes:
    """MAC: one shared key. Whoever can check a tag can also make one."""
    return hmac.new(key, message, hashlib.sha256).digest()


def mac_ok(key: bytes, message: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(mac(key, message), tag)


def signature_ok(public_key, message: bytes, signature: bytes) -> bool:
    """Signature: the private key signs, the public key only checks."""
    try:
        public_key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


def main() -> int:
    shared_key = os.urandom(32)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    print(f"message: {MESSAGE.decode()}")
    print(f"changed: {CHANGED.decode()}   (what someone on the path sends instead)")
    print()

    print("HASH (SHA-256), no key")
    print(f"  digest of message: {digest(MESSAGE).hex()[:32]}...")
    print(f"  digest of changed: {digest(CHANGED).hex()[:32]}...")
    sent_digest = digest(CHANGED)  # no key is needed, so the sender of `changed` makes it
    print("  the sender of `changed` computes its digest and sends both:")
    print(f"  receiver's check passes: {digest(CHANGED) == sent_digest}")
    print()

    tag = mac(shared_key, MESSAGE)
    print("MAC (HMAC-SHA-256), one shared key")
    print(f"  tag: {tag.hex()[:32]}...")
    print(f"  message with its tag:         {mac_ok(shared_key, MESSAGE, tag)}")
    print(f"  changed with the old tag:     {mac_ok(shared_key, CHANGED, tag)}")
    print(
        f"  changed, tag made by any key holder: {mac_ok(shared_key, CHANGED, mac(shared_key, CHANGED))}"
    )
    print()

    signature = private_key.sign(MESSAGE)
    print("SIGNATURE (Ed25519), private key signs, public key verifies")
    print(f"  signature: {signature.hex()[:32]}... ({len(signature)} bytes)")
    print(f"  message with its signature:   {signature_ok(public_key, MESSAGE, signature)}")
    print(f"  changed with the old signature: {signature_ok(public_key, CHANGED, signature)}")
    print("  the public key has no sign operation, so a verifier cannot make a signature")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
