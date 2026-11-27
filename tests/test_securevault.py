"""Tests for SecureVault: round-trip, tamper detection, and a wrong key."""

from pathlib import Path

import pytest

from securevault.crypto import (
    SecureVaultError,
    decrypt_file,
    encrypt_file,
    generate_keypair,
    hmac_sha256_file,
    load_private_key,
    load_public_key,
    sha256_file,
    sign_file,
    verify_file,
)

PASSWORD = b"lab-test-password"
PLAINTEXT = b"CSSF3025 SecureVault lab note.\nIf one byte changes, auth must fail.\n"


@pytest.fixture
def alice(tmp_path: Path):
    """A first key pair (the intended sender / recipient)."""
    priv = tmp_path / "alice-private.pem"
    pub = tmp_path / "alice-public.pem"
    generate_keypair(priv, pub, PASSWORD)
    return {
        "priv_path": priv,
        "pub_path": pub,
        "priv": load_private_key(priv, PASSWORD),
        "pub": load_public_key(pub),
    }


@pytest.fixture
def bob(tmp_path: Path):
    """A second, unrelated key pair."""
    priv = tmp_path / "bob-private.pem"
    pub = tmp_path / "bob-public.pem"
    generate_keypair(priv, pub, PASSWORD)
    return {
        "priv": load_private_key(priv, PASSWORD),
        "pub": load_public_key(pub),
    }


def test_encrypt_decrypt_roundtrip(tmp_path: Path, alice):
    src = tmp_path / "message.txt"
    enc = tmp_path / "message.txt.sv"
    out = tmp_path / "message.out.txt"
    src.write_bytes(PLAINTEXT)

    encrypt_file(src, enc, alice["pub"])
    assert enc.is_file()
    assert enc.read_bytes() != PLAINTEXT
    assert enc.read_bytes()[:4] == b"SV01"

    decrypt_file(enc, out, alice["priv"])
    assert out.read_bytes() == PLAINTEXT


def test_tamper_detection_on_ciphertext(tmp_path: Path, alice):
    src = tmp_path / "message.txt"
    enc = tmp_path / "message.txt.sv"
    out = tmp_path / "should-not-be-written.txt"
    src.write_bytes(PLAINTEXT)
    encrypt_file(src, enc, alice["pub"])

    tampered = bytearray(enc.read_bytes())
    tampered[-20] ^= 0x01  # flip one bit in the ciphertext / tag region
    enc.write_bytes(tampered)

    with pytest.raises(SecureVaultError, match="tampered"):
        decrypt_file(enc, out, alice["priv"])
    assert not out.exists()


def test_wrong_key_cannot_decrypt(tmp_path: Path, alice, bob):
    src = tmp_path / "message.txt"
    enc = tmp_path / "message.txt.sv"
    out = tmp_path / "should-not-be-written.txt"
    src.write_bytes(PLAINTEXT)
    encrypt_file(src, enc, alice["pub"])

    with pytest.raises(SecureVaultError, match="wrong private key"):
        decrypt_file(enc, out, bob["priv"])
    assert not out.exists()


def test_sign_verify_roundtrip(tmp_path: Path, alice):
    src = tmp_path / "message.txt"
    sig = tmp_path / "message.txt.sig"
    src.write_bytes(PLAINTEXT)
    sign_file(src, sig, alice["priv"])
    verify_file(src, sig, alice["pub"])  # does not raise


def test_tamper_detection_on_signed_file(tmp_path: Path, alice):
    src = tmp_path / "message.txt"
    sig = tmp_path / "message.txt.sig"
    src.write_bytes(PLAINTEXT)
    sign_file(src, sig, alice["priv"])

    changed = bytearray(src.read_bytes())
    changed[0] ^= 0x01
    src.write_bytes(changed)

    with pytest.raises(SecureVaultError, match="verification failed"):
        verify_file(src, sig, alice["pub"])


def test_wrong_key_cannot_verify(tmp_path: Path, alice, bob):
    src = tmp_path / "message.txt"
    sig = tmp_path / "message.txt.sig"
    src.write_bytes(PLAINTEXT)
    sign_file(src, sig, alice["priv"])

    with pytest.raises(SecureVaultError, match="verification failed"):
        verify_file(src, sig, bob["pub"])


def test_sha256_and_hmac_change_when_file_changes(tmp_path: Path):
    path = tmp_path / "message.txt"
    path.write_bytes(PLAINTEXT)
    digest = sha256_file(path)
    mac = hmac_sha256_file(path, b"shared-secret")

    assert len(digest) == 64
    assert len(mac) == 64
    assert digest != mac

    path.write_bytes(PLAINTEXT + b"x")
    assert sha256_file(path) != digest
    assert hmac_sha256_file(path, b"shared-secret") != mac


def test_wrong_password_rejected(tmp_path: Path, alice):
    with pytest.raises(SecureVaultError, match="password"):
        load_private_key(alice["priv_path"], b"not-the-password")
