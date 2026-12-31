"""Envelope encryption: round trip, tamper detection, rotation by re-wrapping only."""

from __future__ import annotations

import base64
import json

import pytest
from cryptolab import envelope
from cryptolab.envelope import EnvelopeError, LocalKeyService

PLAINTEXT = b"quarterly numbers: do not forward\n"


@pytest.fixture
def service(tmp_path) -> LocalKeyService:
    service = LocalKeyService(tmp_path / "keyservice")
    service.init()
    return service


def test_round_trip(service):
    sealed = envelope.encrypt(PLAINTEXT, service)
    assert envelope.decrypt(sealed, service) == PLAINTEXT


def test_the_envelope_holds_no_plaintext_and_no_bare_data_key(service, tmp_path):
    sealed = envelope.encrypt(PLAINTEXT, service)
    assert PLAINTEXT not in base64.b64decode(sealed["ciphertext"])
    # 256-bit key + 8 bytes of AES key wrap integrity data
    assert len(base64.b64decode(sealed["wrapped_key"])) == 40
    assert sealed["kek_id"] == "kek-1"


def test_every_file_gets_its_own_data_key_and_nonce(service):
    first, second = envelope.encrypt(PLAINTEXT, service), envelope.encrypt(PLAINTEXT, service)
    assert first["wrapped_key"] != second["wrapped_key"]
    assert first["nonce"] != second["nonce"]
    assert first["ciphertext"] != second["ciphertext"]


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "wrapped_key"])
def test_a_changed_envelope_is_rejected(service, field):
    sealed = envelope.encrypt(PLAINTEXT, service)
    raw = bytearray(base64.b64decode(sealed[field]))
    raw[0] ^= 0x01
    sealed[field] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(EnvelopeError):
        envelope.decrypt(sealed, service)


def test_rotation_rewraps_the_key_and_leaves_the_ciphertext_alone(service):
    sealed = envelope.encrypt(PLAINTEXT, service)
    assert service.rotate() == "kek-2"
    assert envelope.decrypt(sealed, service) == PLAINTEXT  # the old KEK is still there

    moved = envelope.rewrap(sealed, service)
    assert moved["kek_id"] == "kek-2"
    assert moved["wrapped_key"] != sealed["wrapped_key"]
    assert moved["ciphertext"] == sealed["ciphertext"]
    assert moved["nonce"] == sealed["nonce"]
    assert envelope.decrypt(moved, service) == PLAINTEXT


def test_new_files_use_the_current_key_after_rotation(service):
    service.rotate()
    assert envelope.encrypt(PLAINTEXT, service)["kek_id"] == "kek-2"


def test_retiring_a_key_loses_files_that_were_not_rewrapped(service):
    left_behind = envelope.encrypt(PLAINTEXT, service)
    moved = envelope.encrypt(PLAINTEXT, service)
    service.rotate()
    moved = envelope.rewrap(moved, service)
    service.retire("kek-1")

    assert envelope.decrypt(moved, service) == PLAINTEXT
    with pytest.raises(EnvelopeError, match="kek-1 is not in the key service"):
        envelope.decrypt(left_behind, service)


def test_the_current_key_cannot_be_retired(service):
    with pytest.raises(EnvelopeError, match="rotate before you retire"):
        service.retire("kek-1")


def test_command_line_round_trip(tmp_path, capsys):
    keys = ["--keys", str(tmp_path / "ks")]
    report = tmp_path / "report.txt"
    report.write_bytes(PLAINTEXT)

    assert envelope.main([*keys, "init"]) == 0
    assert envelope.main([*keys, "encrypt", str(report)]) == 0
    sealed_file = tmp_path / "report.txt.enc"
    before = json.loads(sealed_file.read_text())
    assert envelope.main([*keys, "rotate"]) == 0
    assert envelope.main([*keys, "rewrap", str(sealed_file)]) == 0
    assert envelope.main([*keys, "retire", "kek-1"]) == 0
    after = json.loads(sealed_file.read_text())
    assert (after["kek_id"], after["ciphertext"]) == ("kek-2", before["ciphertext"])

    capsys.readouterr()
    assert envelope.main([*keys, "decrypt", str(sealed_file)]) == 0
    assert capsys.readouterr().out == PLAINTEXT.decode()


def test_command_line_reports_a_changed_file(tmp_path, capsys):
    keys = ["--keys", str(tmp_path / "ks")]
    report = tmp_path / "report.txt"
    report.write_bytes(PLAINTEXT)
    envelope.main([*keys, "init"])
    envelope.main([*keys, "encrypt", str(report)])
    sealed_file = tmp_path / "report.txt.enc"
    sealed = json.loads(sealed_file.read_text())
    raw = bytearray(base64.b64decode(sealed["ciphertext"]))
    raw[-1] ^= 0x01
    sealed["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    sealed_file.write_text(json.dumps(sealed))

    assert envelope.main([*keys, "decrypt", str(sealed_file)]) == 1
    assert "the ciphertext was changed" in capsys.readouterr().err
