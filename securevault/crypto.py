"""Cryptographic operations used by SecureVault.

Every primitive here comes from the well-reviewed `cryptography` library.
We do not invent our own AES, RSA, hashing or padding.

Hybrid encryption file format (big-endian), written by encrypt() and
read by decrypt():

    4 bytes  magic               b"SV01"
    2 bytes  wrapped_key_len     length of the RSA-wrapped AES key
    N bytes  wrapped_key         AES-256 key encrypted with RSA-OAEP
    12 bytes nonce               random nonce for AES-GCM
    rest     ciphertext || tag   AES-256-GCM output (tag is the last 16 bytes)

The header (magic + length + wrapped key) is passed to AES-GCM as
associated data, so changing the header also fails authentication.
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"SV01"
NONCE_LEN = 12
AES_KEY_LEN = 32  # 256 bits
RSA_KEY_SIZE = 2048


class SecureVaultError(Exception):
    """A user-facing error from a SecureVault operation."""


def generate_keypair_bytes(password: bytes) -> tuple[bytes, bytes]:
    """Create an RSA-2048 key pair and return (private_pem, public_pem).

    The private key PEM is encrypted with the given password
    (BestAvailableEncryption, currently AES-256). The public key is
    in the clear, which is normal: it is meant to be shared.
    """
    if not password:
        raise SecureVaultError("A non-empty password is required to protect the private key.")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)

    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_bytes, pub_bytes


def generate_keypair(priv_path: Path, pub_path: Path, password: bytes) -> None:
    """Create an RSA-2048 key pair and write both keys as PEM files.

    The private key is encrypted with the given password
    (BestAvailableEncryption, currently AES-256). The public key is
    stored in the clear, which is normal: it is meant to be shared.
    """
    priv_bytes, pub_bytes = generate_keypair_bytes(password)

    priv_path = Path(priv_path)
    pub_path = Path(pub_path)
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    priv_path.write_bytes(priv_bytes)
    pub_path.write_bytes(pub_bytes)
    # Restrict the private key so only the owner can read it (best-effort
    # on Windows, where chmod is limited).
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass


def load_private_key_bytes(data: bytes, password: bytes):
    """Load a password-protected PEM private key from bytes."""
    try:
        return serialization.load_pem_private_key(data, password=password)
    except (ValueError, TypeError) as exc:
        raise SecureVaultError(
            "Could not load the private key. Check the file path and password."
        ) from exc


def load_private_key(priv_path: Path, password: bytes):
    """Load a password-protected PEM private key."""
    return load_private_key_bytes(Path(priv_path).read_bytes(), password)


def load_public_key_bytes(data: bytes):
    """Load a PEM public key from bytes."""
    try:
        return serialization.load_pem_public_key(data)
    except ValueError as exc:
        raise SecureVaultError("Could not load the public key.") from exc


def load_public_key(pub_path: Path):
    """Load a PEM public key."""
    data = Path(pub_path).read_bytes()
    try:
        return serialization.load_pem_public_key(data)
    except ValueError as exc:
        raise SecureVaultError(f"Could not load the public key from {pub_path}.") from exc


def _oaep():
    """RSA-OAEP with SHA-256, used to wrap/unwrap the AES session key."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _pss():
    """RSA-PSS padding for signatures (a modern, recommended scheme)."""
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def encrypt_bytes(plaintext: bytes, public_key) -> bytes:
    """Hybrid-encrypt bytes: AES-256-GCM for the payload, RSA-OAEP for the key."""
    aes_key = os.urandom(AES_KEY_LEN)
    nonce = os.urandom(NONCE_LEN)

    wrapped_key = public_key.encrypt(aes_key, _oaep())
    header = MAGIC + len(wrapped_key).to_bytes(2, "big") + wrapped_key

    # Associated data binds the header to the ciphertext. If an attacker
    # swaps the wrapped key, AES-GCM authentication will fail.
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, associated_data=header)

    return header + nonce + ciphertext


def encrypt_file(in_path: Path, out_path: Path, public_key) -> None:
    """Hybrid-encrypt a file: AES-256-GCM for the bytes, RSA-OAEP for the key."""
    Path(out_path).write_bytes(encrypt_bytes(Path(in_path).read_bytes(), public_key))


def decrypt_bytes(data: bytes, private_key) -> bytes:
    """Decrypt a SecureVault blob and return the recovered plaintext."""
    min_len = 4 + 2 + NONCE_LEN + 16  # magic, length, nonce, GCM tag
    if len(data) < min_len:
        raise SecureVaultError("File is too short to be a SecureVault file.")
    if data[:4] != MAGIC:
        raise SecureVaultError("Not a SecureVault file (missing SV01 header).")

    wrapped_len = int.from_bytes(data[4:6], "big")
    offset = 6
    wrapped_key = data[offset : offset + wrapped_len]
    offset += wrapped_len
    if len(wrapped_key) != wrapped_len:
        raise SecureVaultError("File is truncated: wrapped key is incomplete.")

    nonce = data[offset : offset + NONCE_LEN]
    offset += NONCE_LEN
    if len(nonce) != NONCE_LEN:
        raise SecureVaultError("File is truncated: nonce is incomplete.")

    ciphertext = data[offset:]
    if len(ciphertext) < 16:
        raise SecureVaultError("File is truncated: ciphertext or GCM tag is missing.")

    header = MAGIC + wrapped_len.to_bytes(2, "big") + wrapped_key

    try:
        aes_key = private_key.decrypt(wrapped_key, _oaep())
    except ValueError as exc:
        raise SecureVaultError(
            "Could not unwrap the AES key. This is usually the wrong private "
            "key, or the file header is corrupt."
        ) from exc

    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext, associated_data=header)
    except InvalidTag as exc:
        raise SecureVaultError(
            "Decryption failed. The file may have been tampered with, "
            "or it was encrypted with a different key."
        ) from exc


def decrypt_file(in_path: Path, out_path: Path, private_key) -> None:
    """Decrypt a SecureVault file and write the recovered plaintext."""
    Path(out_path).write_bytes(decrypt_bytes(Path(in_path).read_bytes(), private_key))


def sign_bytes(message: bytes, private_key) -> bytes:
    """Sign bytes with RSA-PSS and SHA-256. Returns the raw signature."""
    return private_key.sign(message, _pss(), hashes.SHA256())


def sign_file(in_path: Path, sig_path: Path, private_key) -> None:
    """Sign a file with RSA-PSS and SHA-256. The signature is written as raw bytes."""
    Path(sig_path).write_bytes(sign_bytes(Path(in_path).read_bytes(), private_key))


def verify_bytes(message: bytes, signature: bytes, public_key) -> None:
    """Verify an RSA-PSS signature. Raises SecureVaultError if it does not match."""
    try:
        public_key.verify(signature, message, _pss(), hashes.SHA256())
    except InvalidSignature as exc:
        raise SecureVaultError(
            "Signature verification failed. The file may have been changed, "
            "or it was signed with a different key."
        ) from exc


def verify_file(in_path: Path, sig_path: Path, public_key) -> None:
    """Verify an RSA-PSS signature. Raises SecureVaultError if it does not match."""
    verify_bytes(Path(in_path).read_bytes(), Path(sig_path).read_bytes(), public_key)


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of bytes, as lowercase hex."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize().hex()


def sha256_file(in_path: Path) -> str:
    """Return the SHA-256 digest of a file, as lowercase hex."""
    return sha256_bytes(Path(in_path).read_bytes())


def hmac_sha256_bytes(data: bytes, key: bytes) -> str:
    """Return the HMAC-SHA256 of bytes, as lowercase hex.

    HMAC is a message authentication code: it needs a shared secret key.
    Unlike a digital signature, anyone who can verify an HMAC can also
    create one, so it does not give non-repudiation.
    """
    if not key:
        raise SecureVaultError("A non-empty HMAC key is required.")
    mac = hmac.HMAC(key, hashes.SHA256())
    mac.update(data)
    return mac.finalize().hex()


def hmac_sha256_file(in_path: Path, key: bytes) -> str:
    """Return the HMAC-SHA256 of a file, as lowercase hex.

    HMAC is a message authentication code: it needs a shared secret key.
    Unlike a digital signature, anyone who can verify an HMAC can also
    create one, so it does not give non-repudiation.
    """
    return hmac_sha256_bytes(Path(in_path).read_bytes(), key)
