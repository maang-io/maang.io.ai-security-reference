"""The small snippets the concept lessons quote."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptolab import passwords, primitives


def test_a_hash_needs_no_key_so_anyone_can_recompute_it():
    assert primitives.digest(primitives.MESSAGE) != primitives.digest(primitives.CHANGED)
    assert primitives.digest(primitives.CHANGED) == primitives.digest(primitives.CHANGED)


def test_a_mac_needs_the_key_to_make_and_to_check():
    key = os.urandom(32)
    tag = primitives.mac(key, primitives.MESSAGE)
    assert primitives.mac_ok(key, primitives.MESSAGE, tag)
    assert not primitives.mac_ok(key, primitives.CHANGED, tag)
    assert not primitives.mac_ok(os.urandom(32), primitives.MESSAGE, tag)
    # The limit of a MAC: the verifier holds the same key, so the verifier can make tags.
    assert primitives.mac_ok(key, primitives.CHANGED, primitives.mac(key, primitives.CHANGED))


def test_a_signature_is_checked_with_a_key_that_cannot_sign():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    signature = private_key.sign(primitives.MESSAGE)
    assert primitives.signature_ok(public_key, primitives.MESSAGE, signature)
    assert not primitives.signature_ok(public_key, primitives.CHANGED, signature)
    assert not hasattr(public_key, "sign")


def test_primitives_demo_runs(capsys):
    assert primitives.main() == 0
    assert "SIGNATURE (Ed25519)" in capsys.readouterr().out


# A small cost setting keeps the tests fast. The demo uses the real one.
FAST = 2**12


def test_a_bare_hash_gives_the_same_value_for_the_same_password():
    assert passwords.bare_hash("hunter2") == passwords.bare_hash("hunter2")


def test_scrypt_gives_a_different_value_each_time_and_still_verifies():
    first, second = (
        passwords.hash_password("hunter2", n=FAST),
        passwords.hash_password("hunter2", n=FAST),
    )
    assert first != second
    assert passwords.check_password("hunter2", first)
    assert passwords.check_password("hunter2", second)
    assert not passwords.check_password("hunter3", first)


def test_the_stored_value_carries_its_own_cost_settings():
    stored = passwords.hash_password("hunter2", n=FAST)
    assert stored.startswith(f"scrypt${FAST}$8$1$")
    assert "hunter2" not in stored
