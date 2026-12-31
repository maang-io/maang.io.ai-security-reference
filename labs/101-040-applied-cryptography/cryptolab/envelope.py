"""Envelope encryption: a data key encrypts the file, a key-encryption key wraps the data key.

    uv run python -m cryptolab.envelope init
    uv run python -m cryptolab.envelope encrypt report.txt
    uv run python -m cryptolab.envelope show report.txt.enc
    uv run python -m cryptolab.envelope decrypt report.txt.enc
    uv run python -m cryptolab.envelope rotate
    uv run python -m cryptolab.envelope rewrap report.txt.enc
    uv run python -m cryptolab.envelope retire kek-1

`LocalKeyService` is a stand-in for a real key service (a cloud KMS or a hardware module).
A real one keeps the key-encryption key inside the service and only answers wrap and
unwrap calls. This one keeps its keys in a local file, so that the lab runs offline. That
file is the one thing a real system would never have on the application's disk.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

DEFAULT_KEY_DIR = ".keyservice"
FORMAT = "cryptolab-envelope-v1"
NONCE_BYTES = 12  # 96 bits, the nonce size AES-GCM is designed for


class EnvelopeError(Exception):
    """Decryption or unwrapping failed. The message is safe to show to a user."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


class LocalKeyService:
    """Holds key-encryption keys (KEKs) by id. Callers never see a KEK, only wrap and unwrap."""

    def __init__(self, directory: str | Path = DEFAULT_KEY_DIR):
        self._file = Path(directory) / "keys.json"

    # -- storage (lab only: a real key service keeps this inside its own boundary) --

    def _load(self) -> dict:
        if not self._file.exists():
            raise EnvelopeError(f"no key service at {self._file.parent}; run `init` first")
        return json.loads(self._file.read_text())

    def _save(self, state: dict) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True)
        self._file.touch(mode=0o600, exist_ok=True)
        self._file.write_text(json.dumps(state, indent=2) + "\n")

    def init(self) -> str:
        if self._file.exists():
            raise EnvelopeError(f"key service already exists at {self._file.parent}")
        self._save({"current": "kek-1", "keys": {"kek-1": _b64(AESGCM.generate_key(256))}})
        return "kek-1"

    # -- the interface a real key service offers --

    @property
    def current_key_id(self) -> str:
        return self._load()["current"]

    def key_ids(self) -> list[str]:
        return sorted(self._load()["keys"], key=lambda key_id: int(key_id.split("-")[1]))

    def wrap(self, data_key: bytes) -> tuple[str, bytes]:
        """Wrap a data key under the current KEK. Returns the KEK id and the wrapped key."""
        state = self._load()
        key_id = state["current"]
        return key_id, aes_key_wrap(_unb64(state["keys"][key_id]), data_key)

    def unwrap(self, key_id: str, wrapped: bytes) -> bytes:
        state = self._load()
        if key_id not in state["keys"]:
            raise EnvelopeError(f"{key_id} is not in the key service (retired or never existed)")
        try:
            return aes_key_unwrap(_unb64(state["keys"][key_id]), wrapped)
        except InvalidUnwrap:
            raise EnvelopeError(f"the wrapped key does not unwrap under {key_id}") from None

    def rotate(self) -> str:
        """Create a new KEK and make it current. Old KEKs stay, so old files still open."""
        state = self._load()
        new_id = f"kek-{max(int(key_id.split('-')[1]) for key_id in state['keys']) + 1}"
        state["keys"][new_id] = _b64(AESGCM.generate_key(256))
        state["current"] = new_id
        self._save(state)
        return new_id

    def rewrap(self, key_id: str, wrapped: bytes) -> tuple[str, bytes]:
        """Unwrap under the old KEK and wrap under the current one, inside the service."""
        return self.wrap(self.unwrap(key_id, wrapped))

    def retire(self, key_id: str) -> None:
        """Delete a KEK. Every data key still wrapped under it is lost for good."""
        state = self._load()
        if key_id == state["current"]:
            raise EnvelopeError(f"{key_id} is the current key; rotate before you retire it")
        if key_id not in state["keys"]:
            raise EnvelopeError(f"{key_id} is not in the key service")
        del state["keys"][key_id]
        self._save(state)


def encrypt(plaintext: bytes, service: LocalKeyService) -> dict:
    """Encrypt with a fresh data key, then keep only the wrapped copy of that key."""
    data_key = AESGCM.generate_key(256)  # one new key per file
    nonce = os.urandom(NONCE_BYTES)  # so a random nonce is used once under this key
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, FORMAT.encode())
    key_id, wrapped = service.wrap(data_key)
    return {
        "format": FORMAT,
        "kek_id": key_id,
        "wrapped_key": _b64(wrapped),
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),  # AES-GCM appends its 16-byte tag
    }


def decrypt(envelope: dict, service: LocalKeyService) -> bytes:
    if envelope.get("format") != FORMAT:
        raise EnvelopeError("not a cryptolab envelope")
    data_key = service.unwrap(envelope["kek_id"], _unb64(envelope["wrapped_key"]))
    try:
        return AESGCM(data_key).decrypt(
            _unb64(envelope["nonce"]), _unb64(envelope["ciphertext"]), FORMAT.encode()
        )
    except InvalidTag:
        raise EnvelopeError("the ciphertext was changed, or the key is wrong") from None


def rewrap(envelope: dict, service: LocalKeyService) -> dict:
    """Move an envelope to the current KEK. The ciphertext is not read or rewritten."""
    key_id, wrapped = service.rewrap(envelope["kek_id"], _unb64(envelope["wrapped_key"]))
    return {**envelope, "kek_id": key_id, "wrapped_key": _b64(wrapped)}


# -- command line --


def _read_envelope(path: Path) -> dict:
    return json.loads(path.read_text())


def _write_envelope(path: Path, envelope: dict) -> None:
    path.write_text(json.dumps(envelope, indent=2) + "\n")


def _short(text: str, keep: int = 24) -> str:
    return text if len(text) <= keep else f"{text[:keep]}... ({len(_unb64(text))} bytes)"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cryptolab.envelope", description=__doc__.split("\n")[0])
    parser.add_argument("--keys", default=DEFAULT_KEY_DIR, help="key service directory")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create the key service with its first KEK")
    commands.add_parser("rotate", help="create a new KEK and make it current")
    commands.add_parser("keys", help="list KEK ids (never the keys)")
    for name, text in [
        ("encrypt", "write FILE.enc"),
        ("decrypt", "print the plaintext of FILE.enc"),
        ("show", "print the envelope fields of FILE.enc"),
        ("rewrap", "move FILE.enc to the current KEK"),
    ]:
        commands.add_parser(name, help=text).add_argument("file", type=Path)
    commands.add_parser("retire", help="delete an old KEK").add_argument("key_id")
    args = parser.parse_args(argv)
    service = LocalKeyService(args.keys)

    try:
        if args.command == "init":
            print(f"key service created in {args.keys}/ with key-encryption key {service.init()}")
        elif args.command == "rotate":
            print(f"new key-encryption key {service.rotate()} is now current")
            print("existing files still name their old key; run `rewrap` on each")
        elif args.command == "keys":
            current = service.current_key_id
            for key_id in service.key_ids():
                print(f"{key_id}{'  (current)' if key_id == current else ''}")
        elif args.command == "encrypt":
            envelope = encrypt(args.file.read_bytes(), service)
            out = args.file.with_name(args.file.name + ".enc")
            _write_envelope(out, envelope)
            print(f"wrote {out}")
            print(f"data key: new, 256 bits, wrapped under {envelope['kek_id']}, then discarded")
        elif args.command == "decrypt":
            sys.stdout.write(decrypt(_read_envelope(args.file), service).decode())
        elif args.command == "show":
            for field, value in _read_envelope(args.file).items():
                print(f"{field:<12} {_short(value) if field != 'format' else value}")
        elif args.command == "rewrap":
            before = _read_envelope(args.file)
            after = rewrap(before, service)
            _write_envelope(args.file, after)
            print(f"{args.file}: wrapped key moved from {before['kek_id']} to {after['kek_id']}")
            same = before["ciphertext"] == after["ciphertext"]
            print(f"ciphertext unchanged: {same}")
        elif args.command == "retire":
            service.retire(args.key_id)
            print(f"{args.key_id} deleted; files still wrapped under it cannot be opened")
    except EnvelopeError as err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
