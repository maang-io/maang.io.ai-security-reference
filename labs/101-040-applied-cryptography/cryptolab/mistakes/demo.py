"""Run each mistake and its correction on toy data.

uv run python -m cryptolab.mistakes.demo            # all three
uv run python -m cryptolab.mistakes.demo nonce      # or: mode, mac
"""

from __future__ import annotations

import argparse
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptolab.mistakes import (
    attacks,
    mac_compare_right,
    mac_compare_wrong,
    nonce_reuse_right,
    nonce_reuse_wrong,
    unauthenticated_right,
    unauthenticated_wrong,
)

KNOWN = b"status=ok;note=nightly backup finished"
SECRET = b"status=ok;token=tok_lab_7Q2M9X4L;end=1"
PAYMENT = b"to=carol;amount=0000100;ref=invoice-88"
FORGED = b"to=mallory;amount=9999999;ref=invoice-88"


def demo_nonce() -> None:
    print("MISTAKE 1: a nonce used twice with AES-GCM")
    print(f"  message 1 (the outsider knows it): {KNOWN.decode()}")
    print(f"  message 2 (secret):                {SECRET.decode()}")
    for name, module in [("wrong", nonce_reuse_wrong), ("right", nonce_reuse_right)]:
        key = AESGCM.generate_key(256)
        nonce_1, ciphertext_1 = module.encrypt(key, KNOWN)
        nonce_2, ciphertext_2 = module.encrypt(key, SECRET)
        read = attacks.read_second_message(ciphertext_1, KNOWN, ciphertext_2)
        print(f"  {name}: nonce_reuse_{name}.py")
        print(f"    nonces equal:            {nonce_1 == nonce_2}")
        print(f"    c1 XOR c2 == p1 XOR p2:  {_xors_match(ciphertext_1, ciphertext_2)}")
        print(f"    outsider reads message 2 as: {_printable(read)}")


def _xors_match(ciphertext_1: bytes, ciphertext_2: bytes) -> bool:
    return attacks.xor_of_plaintexts(ciphertext_1, ciphertext_2) == attacks.xor(KNOWN, SECRET)


def _printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def demo_mode() -> None:
    print("MISTAKE 2: encryption without authentication (AES-CTR)")
    print(f"  plaintext:  {PAYMENT.decode()}")
    offset = PAYMENT.index(b"amount=") + len(b"amount=")
    print(f"  the outsider knows the format: the amount starts at byte {offset}")
    key = os.urandom(32)

    message = unauthenticated_wrong.encrypt(key, PAYMENT)
    edited = attacks.rewrite_field(message, 16 + offset, b"0000100", b"9000100")
    print("  wrong: unauthenticated_wrong.py")
    print(f"    ciphertext bytes changed: {sum(a != b for a, b in zip(message, edited))}")
    print(f"    decrypts to: {unauthenticated_wrong.decrypt(key, edited).decode()}")
    print("    error raised: none")

    message = unauthenticated_right.encrypt(key, PAYMENT)
    edited = attacks.rewrite_field(message, 12 + offset, b"0000100", b"9000100")
    print("  right: unauthenticated_right.py")
    print(f"    ciphertext bytes changed: {sum(a != b for a, b in zip(message, edited))}")
    try:
        unauthenticated_right.decrypt(key, edited)
        print("    decrypts: yes")
    except InvalidTag:
        print("    decrypts to: nothing")
        print("    error raised: cryptography.exceptions.InvalidTag")


def demo_mac() -> None:
    print("MISTAKE 3: a MAC compared with ==")
    print(f"  the outsider wants a valid tag for: {FORGED.decode()}")
    print("  the outsider sees, for each try: accepted or not, and bytes compared")
    for name, module in [("wrong", mac_compare_wrong), ("right", mac_compare_right)]:
        key = os.urandom(32)
        real = module.tag_for(key, FORGED)
        probe = real[:5] + bytes(b ^ 0xFF for b in real[5:])  # first 5 bytes right
        _, compared_none = module.verify_counted(key, FORGED, bytes(b ^ 0xFF for b in real))
        _, compared_five = module.verify_counted(key, FORGED, probe)
        tag, tries = attacks.guess_tag(
            lambda guess, m=module, k=key: m.verify_counted(k, FORGED, guess)
        )
        print(f"  {name}: mac_compare_{name}.py")
        print(f"    bytes compared, guess with 0 leading bytes right: {compared_none}")
        print(f"    bytes compared, guess with 5 leading bytes right: {compared_five}")
        if tag is None:
            print(
                f"    tag found: no, gave up after {tries} tries (the count is the same for every guess)"
            )
        else:
            accepted = module.verify(key, FORGED, tag)
            print(f"    tag found: yes, after {tries} tries (32 x 256 = 8192 at most)")
            print(f"    verify() accepts the forged message: {accepted}")


DEMOS = {"nonce": demo_nonce, "mode": demo_mode, "mac": demo_mac}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cryptolab.mistakes.demo")
    parser.add_argument("which", nargs="?", choices=sorted(DEMOS), help="default: all three")
    args = parser.parse_args(argv)
    chosen = [args.which] if args.which else ["nonce", "mode", "mac"]
    for i, name in enumerate(chosen):
        if i:
            print()
        DEMOS[name]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
