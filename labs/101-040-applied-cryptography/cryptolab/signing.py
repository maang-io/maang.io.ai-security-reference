"""Sign a file with Ed25519 and verify it.

    uv run python -m cryptolab.signing keygen
    uv run python -m cryptolab.signing sign release.tar
    uv run python -m cryptolab.signing verify release.tar

The private key signs. The public key verifies and can be given to anyone. A signature
proves that the holder of the private key signed exactly these bytes. It does not prove
that the bytes are safe, or that the key belongs to the person you think it does.
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DEFAULT_KEY_DIR = ".signing"


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (private key PEM, public key PEM)."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),  # lab only: a real signing key is not a bare file
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem


def sign(data: bytes, private_pem: bytes) -> bytes:
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("expected an Ed25519 private key")
    return private_key.sign(data)


def verify(data: bytes, signature: bytes, public_pem: bytes) -> bool:
    public_key = serialization.load_pem_public_key(public_pem)
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("expected an Ed25519 public key")
    try:
        public_key.verify(signature, data)
    except InvalidSignature:
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cryptolab.signing", description=__doc__.split("\n")[0])
    parser.add_argument("--keys", default=DEFAULT_KEY_DIR, help="directory for the key pair")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keygen", help="create private.pem and public.pem")
    commands.add_parser("sign", help="write FILE.sig").add_argument("file", type=Path)
    commands.add_parser("verify", help="check FILE against FILE.sig").add_argument(
        "file", type=Path
    )
    args = parser.parse_args(argv)
    keys = Path(args.keys)

    if args.command == "keygen":
        if (keys / "private.pem").exists():
            print(f"error: {keys}/private.pem already exists", file=sys.stderr)
            return 1
        private_pem, public_pem = generate_keypair()
        keys.mkdir(parents=True, exist_ok=True)
        fd = os.open(keys / "private.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_pem)
        (keys / "public.pem").write_bytes(public_pem)
        print(f"wrote {keys}/private.pem (keep secret) and {keys}/public.pem (give to anyone)")
        return 0

    signature_file = args.file.with_name(args.file.name + ".sig")
    if args.command == "sign":
        signature = sign(args.file.read_bytes(), (keys / "private.pem").read_bytes())
        signature_file.write_text(base64.b64encode(signature).decode("ascii") + "\n")
        print(f"wrote {signature_file} ({len(signature)}-byte Ed25519 signature)")
        return 0

    signature = base64.b64decode(signature_file.read_text())
    if verify(args.file.read_bytes(), signature, (keys / "public.pem").read_bytes()):
        print(f"OK: {args.file} matches {signature_file} under {keys}/public.pem")
        return 0
    print(f"FAILED: {args.file} does not match {signature_file}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
