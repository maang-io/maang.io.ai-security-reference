"""Ed25519: a signature verifies for the signed bytes and for nothing else."""

from __future__ import annotations

from cryptolab import signing

ARTIFACT = b"release 1.4.2\n" * 64


def test_sign_then_verify():
    private_pem, public_pem = signing.generate_keypair()
    signature = signing.sign(ARTIFACT, private_pem)
    assert len(signature) == 64
    assert signing.verify(ARTIFACT, signature, public_pem)


def test_one_changed_byte_fails():
    private_pem, public_pem = signing.generate_keypair()
    signature = signing.sign(ARTIFACT, private_pem)
    changed = b"R" + ARTIFACT[1:]
    assert not signing.verify(changed, signature, public_pem)


def test_a_changed_signature_fails():
    private_pem, public_pem = signing.generate_keypair()
    signature = bytearray(signing.sign(ARTIFACT, private_pem))
    signature[0] ^= 0x01
    assert not signing.verify(ARTIFACT, bytes(signature), public_pem)


def test_another_key_pair_does_not_verify():
    private_pem, _ = signing.generate_keypair()
    _, other_public_pem = signing.generate_keypair()
    assert not signing.verify(ARTIFACT, signing.sign(ARTIFACT, private_pem), other_public_pem)


def test_command_line(tmp_path, capsys):
    keys = ["--keys", str(tmp_path / "signing")]
    artifact = tmp_path / "release.tar"
    artifact.write_bytes(ARTIFACT)

    assert signing.main([*keys, "keygen"]) == 0
    assert (tmp_path / "signing" / "private.pem").stat().st_mode & 0o777 == 0o600
    assert signing.main([*keys, "sign", str(artifact)]) == 0
    assert signing.main([*keys, "verify", str(artifact)]) == 0

    artifact.write_bytes(ARTIFACT + b"one more line\n")
    capsys.readouterr()
    assert signing.main([*keys, "verify", str(artifact)]) == 1
    assert "FAILED" in capsys.readouterr().err


def test_keygen_does_not_overwrite_a_key(tmp_path):
    keys = ["--keys", str(tmp_path / "signing")]
    assert signing.main([*keys, "keygen"]) == 0
    assert signing.main([*keys, "keygen"]) == 1
