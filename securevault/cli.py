"""Command-line interface for SecureVault.

Examples (run from the project root):

    python -m securevault keygen --priv keys/private.pem --pub keys/public.pem
    python -m securevault encrypt --in note.txt --out note.txt.sv --pub keys/public.pem
    python -m securevault decrypt --in note.txt.sv --out note.txt --priv keys/private.pem
    python -m securevault sign    --in note.txt --sig note.txt.sig --priv keys/private.pem
    python -m securevault verify  --in note.txt --sig note.txt.sig --pub keys/public.pem
    python -m securevault hash    --in note.txt
    python -m securevault hash    --in note.txt --hmac-key 'a-shared-secret'
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from securevault import __version__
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


def _password_bytes(args) -> bytes:
    """Get the private-key password from a flag, a file, or a prompt."""
    if getattr(args, "password", None):
        return args.password.encode("utf-8")
    password_file = getattr(args, "password_file", None)
    if password_file:
        text = Path(password_file).read_text(encoding="utf-8")
        return text.rstrip("\n").encode("utf-8")
    prompt = "Private key password: "
    # Confirm only when creating a new key, not when unlocking one.
    if getattr(args, "command", None) == "keygen":
        first = getpass.getpass(prompt)
        second = getpass.getpass("Confirm password: ")
        if first != second:
            raise SecureVaultError("Passwords do not match.")
        return first.encode("utf-8")
    return getpass.getpass(prompt).encode("utf-8")


def _cmd_keygen(args) -> int:
    password = _password_bytes(args)
    generate_keypair(Path(args.priv), Path(args.pub), password)
    print(f"Wrote password-protected private key: {args.priv}")
    print(f"Wrote public key:                     {args.pub}")
    return 0


def _cmd_encrypt(args) -> int:
    public_key = load_public_key(Path(args.pub))
    encrypt_file(Path(args.input_path), Path(args.output_path), public_key)
    print(f"Encrypted {args.input_path} -> {args.output_path}")
    return 0


def _cmd_decrypt(args) -> int:
    private_key = load_private_key(Path(args.priv), _password_bytes(args))
    decrypt_file(Path(args.input_path), Path(args.output_path), private_key)
    print(f"Decrypted {args.input_path} -> {args.output_path}")
    return 0


def _cmd_sign(args) -> int:
    private_key = load_private_key(Path(args.priv), _password_bytes(args))
    sign_file(Path(args.input_path), Path(args.sig), private_key)
    print(f"Wrote signature: {args.sig}")
    return 0


def _cmd_verify(args) -> int:
    public_key = load_public_key(Path(args.pub))
    verify_file(Path(args.input_path), Path(args.sig), public_key)
    print(f"OK: signature is valid for {args.input_path}")
    return 0


def _cmd_hash(args) -> int:
    path = Path(args.input_path)
    digest = sha256_file(path)
    print(f"SHA-256({args.input_path}) = {digest}")
    if args.hmac_key is not None:
        mac = hmac_sha256_file(path, args.hmac_key.encode("utf-8"))
        print(f"HMAC-SHA256({args.input_path}) = {mac}")
    return 0


def _add_password_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--password",
        help="Private key password (fine for a lab demo; prefer a prompt or --password-file otherwise).",
    )
    parser.add_argument(
        "--password-file",
        help="Read the private key password from this file (first line).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m securevault",
        description="SecureVault: encrypt, decrypt, sign and verify files (CSSF3025 lab project).",
    )
    parser.add_argument("--version", action="version", version=f"SecureVault {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="Generate a password-protected RSA-2048 key pair.")
    keygen.add_argument("--priv", required=True, help="Path for the private key PEM file.")
    keygen.add_argument("--pub", required=True, help="Path for the public key PEM file.")
    _add_password_flags(keygen)
    keygen.set_defaults(func=_cmd_keygen)

    encrypt = sub.add_parser("encrypt", help="Encrypt a file (AES-256-GCM + RSA-OAEP).")
    encrypt.add_argument("--in", dest="input_path", required=True, help="Plaintext file.")
    encrypt.add_argument("--out", dest="output_path", required=True, help="Output .sv file.")
    encrypt.add_argument("--pub", required=True, help="Recipient's public key (PEM).")
    encrypt.set_defaults(func=_cmd_encrypt)

    decrypt = sub.add_parser("decrypt", help="Decrypt a SecureVault file.")
    decrypt.add_argument("--in", dest="input_path", required=True, help="Encrypted .sv file.")
    decrypt.add_argument("--out", dest="output_path", required=True, help="Recovered plaintext.")
    decrypt.add_argument("--priv", required=True, help="Your private key (PEM).")
    _add_password_flags(decrypt)
    decrypt.set_defaults(func=_cmd_decrypt)

    sign = sub.add_parser("sign", help="Sign a file with RSA-PSS and SHA-256.")
    sign.add_argument("--in", dest="input_path", required=True, help="File to sign.")
    sign.add_argument("--sig", required=True, help="Output signature file.")
    sign.add_argument("--priv", required=True, help="Your private key (PEM).")
    _add_password_flags(sign)
    sign.set_defaults(func=_cmd_sign)

    verify = sub.add_parser("verify", help="Verify an RSA-PSS signature.")
    verify.add_argument("--in", dest="input_path", required=True, help="Signed file.")
    verify.add_argument("--sig", required=True, help="Signature file.")
    verify.add_argument("--pub", required=True, help="Signer's public key (PEM).")
    verify.set_defaults(func=_cmd_verify)

    hash_cmd = sub.add_parser("hash", help="SHA-256 a file, optionally with HMAC-SHA256.")
    hash_cmd.add_argument("--in", dest="input_path", required=True, help="File to hash.")
    hash_cmd.add_argument(
        "--hmac-key",
        help="If set, also print HMAC-SHA256 using this string as the shared key.",
    )
    hash_cmd.set_defaults(func=_cmd_hash)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SecureVaultError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
