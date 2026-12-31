"""Each mistake: the wrong version gives something to an outsider, the right version does not.

The "outsider" functions in `cryptolab.mistakes.attacks` never receive a key.
"""

from __future__ import annotations

import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptolab.mistakes import (
    attacks,
    demo,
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
AMOUNT_AT = PAYMENT.index(b"amount=") + len(b"amount=")


# -- mistake 1: nonce reuse under AES-GCM --


def test_reused_nonce_reveals_the_xor_of_the_plaintexts():
    key = AESGCM.generate_key(256)
    nonce_1, ciphertext_1 = nonce_reuse_wrong.encrypt(key, KNOWN)
    nonce_2, ciphertext_2 = nonce_reuse_wrong.encrypt(key, SECRET)

    assert nonce_1 == nonce_2
    assert attacks.xor_of_plaintexts(ciphertext_1, ciphertext_2) == attacks.xor(KNOWN, SECRET)
    # One known message is enough to read the other, with no key.
    assert attacks.read_second_message(ciphertext_1, KNOWN, ciphertext_2) == SECRET


def test_reused_nonce_still_decrypts_so_no_test_of_normal_use_notices():
    key = AESGCM.generate_key(256)
    nonce, ciphertext = nonce_reuse_wrong.encrypt(key, SECRET)
    assert nonce_reuse_wrong.decrypt(key, nonce, ciphertext) == SECRET


def test_fresh_nonces_reveal_nothing_of_the_kind():
    key = AESGCM.generate_key(256)
    nonce_1, ciphertext_1 = nonce_reuse_right.encrypt(key, KNOWN)
    nonce_2, ciphertext_2 = nonce_reuse_right.encrypt(key, SECRET)

    assert nonce_1 != nonce_2
    assert attacks.xor_of_plaintexts(ciphertext_1, ciphertext_2) != attacks.xor(KNOWN, SECRET)
    assert attacks.read_second_message(ciphertext_1, KNOWN, ciphertext_2) != SECRET
    assert nonce_reuse_right.decrypt(key, nonce_2, ciphertext_2) == SECRET


def test_the_same_message_twice_gives_different_ciphertexts_with_fresh_nonces():
    key = AESGCM.generate_key(256)
    assert nonce_reuse_wrong.encrypt(key, KNOWN)[1] == nonce_reuse_wrong.encrypt(key, KNOWN)[1]
    assert nonce_reuse_right.encrypt(key, KNOWN)[1] != nonce_reuse_right.encrypt(key, KNOWN)[1]


# -- mistake 2: encryption without authentication --


def test_ctr_ciphertext_can_be_edited_without_the_key_and_without_an_error():
    key = os.urandom(32)
    message = unauthenticated_wrong.encrypt(key, PAYMENT)
    edited = attacks.rewrite_field(message, 16 + AMOUNT_AT, b"0000100", b"9000100")

    assert unauthenticated_wrong.decrypt(key, edited) == b"to=carol;amount=9000100;ref=invoice-88"


def test_gcm_rejects_the_same_edit():
    key = os.urandom(32)
    message = unauthenticated_right.encrypt(key, PAYMENT)
    edited = attacks.rewrite_field(message, 12 + AMOUNT_AT, b"0000100", b"9000100")

    with pytest.raises(InvalidTag):
        unauthenticated_right.decrypt(key, edited)
    assert unauthenticated_right.decrypt(key, message) == PAYMENT


def test_gcm_rejects_a_change_to_any_single_byte():
    key = os.urandom(32)
    message = unauthenticated_right.encrypt(key, PAYMENT)
    for position in range(len(message)):  # nonce, ciphertext and tag
        edited = bytearray(message)
        edited[position] ^= 0x01
        with pytest.raises(InvalidTag):
            unauthenticated_right.decrypt(key, bytes(edited))


# -- mistake 3: a MAC compared with == --


@pytest.mark.parametrize("module", [mac_compare_wrong, mac_compare_right])
def test_both_versions_accept_and_reject_the_same_tags(module):
    key = os.urandom(32)
    tag = module.tag_for(key, PAYMENT)
    wrong_tag = bytes([tag[0] ^ 1]) + tag[1:]
    for candidate, expected in [(tag, True), (wrong_tag, False), (tag[:-1], False), (b"", False)]:
        assert module.verify(key, PAYMENT, candidate) is expected
        # The counting loop makes the same decision as the real check.
        assert module.verify_counted(key, PAYMENT, candidate)[0] is expected


def _guess_with_right_prefix(tag: bytes, right: int) -> bytes:
    return tag[:right] + bytes(b ^ 0xFF for b in tag[right:])


@pytest.mark.parametrize("right", [0, 1, 5, 31])
def test_early_exit_comparison_tells_how_many_leading_bytes_were_right(right):
    key = os.urandom(32)
    guess = _guess_with_right_prefix(mac_compare_wrong.tag_for(key, PAYMENT), right)
    assert mac_compare_wrong.verify_counted(key, PAYMENT, guess) == (False, right + 1)


@pytest.mark.parametrize("right", [0, 1, 5, 31])
def test_full_scan_comparison_does_the_same_work_whatever_the_guess(right):
    key = os.urandom(32)
    guess = _guess_with_right_prefix(mac_compare_right.tag_for(key, PAYMENT), right)
    assert mac_compare_right.verify_counted(key, PAYMENT, guess) == (False, 32)


def test_the_count_is_enough_to_build_a_valid_tag_one_byte_at_a_time():
    key = os.urandom(32)
    forged = b"to=mallory;amount=9999999;ref=invoice-88"
    tag, tries = attacks.guess_tag(
        lambda guess: mac_compare_wrong.verify_counted(key, forged, guess)
    )

    assert tag is not None
    assert tries <= 32 * 256
    assert mac_compare_wrong.verify(key, forged, tag)  # the real == check accepts it


def test_without_the_count_there_is_nothing_to_build_on():
    key = os.urandom(32)
    forged = b"to=mallory;amount=9999999;ref=invoice-88"
    tag, tries = attacks.guess_tag(
        lambda guess: mac_compare_right.verify_counted(key, forged, guess)
    )

    assert tag is None
    assert tries == 256


def test_demo_runs(capsys):
    assert demo.main([]) == 0
    out = capsys.readouterr().out
    assert "outsider reads message 2 as: " + SECRET.decode() in out
    assert "error raised: cryptography.exceptions.InvalidTag" in out
    assert "tag found: no" in out
