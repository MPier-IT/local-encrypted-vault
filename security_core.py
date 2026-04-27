from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Union

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
SALT_FILE = os.path.join(PROJECT_ROOT, "vault.salt")
PBKDF2_ITERATIONS = 390000
SALT_SIZE = 16
PathLike = Union[str, Path]


def _load_or_create_salt() -> bytes:
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as salt_file:
            return salt_file.read()

    salt = os.urandom(SALT_SIZE)
    with open(SALT_FILE, "wb") as salt_file:
        salt_file.write(salt)
    return salt


def derive_key(password: str) -> bytes:
    if not password:
        raise ValueError("Password must not be empty.")

    salt = _load_or_create_salt()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def _get_fernet(password: str) -> Fernet:
    return Fernet(derive_key(password))


def encrypt_file(input_path: PathLike, password: str, output_path: PathLike | None = None) -> Path:
    source = os.fspath(input_path)
    if not os.path.isfile(source):
        raise FileNotFoundError(f"Input file not found: {source}")

    if output_path is not None:
        destination = os.fspath(output_path)
    else:
        destination = source + ".enc"

    os.makedirs(os.path.dirname(destination) or ".", exist_ok=True)
    with open(source, "rb") as source_file:
        encrypted_data = _get_fernet(password).encrypt(source_file.read())
    with open(destination, "wb") as destination_file:
        destination_file.write(encrypted_data)
    return Path(destination)


def decrypt_file(input_path: PathLike, password: str, output_path: PathLike | None = None) -> Path:
    source = os.fspath(input_path)
    if not os.path.isfile(source):
        raise FileNotFoundError(f"Input file not found: {source}")

    if output_path:
        destination = os.fspath(output_path)
    elif source.endswith(".enc"):
        destination = source[:-4]
    else:
        destination = source + ".dec"

    try:
        with open(source, "rb") as source_file:
            decrypted_data = _get_fernet(password).decrypt(source_file.read())
    except InvalidToken as exc:
        raise ValueError("Invalid password or corrupted encrypted file.") from exc

    os.makedirs(os.path.dirname(destination) or ".", exist_ok=True)
    with open(destination, "wb") as destination_file:
        destination_file.write(decrypted_data)
    return Path(destination)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Encrypt or decrypt files using a PBKDF2-derived key.")
    parser.add_argument("mode", choices=["encrypt", "decrypt"], help="Operation to perform.")
    parser.add_argument("input", help="Path to the input file.")
    parser.add_argument("password", help="Password used to derive the encryption key.")
    parser.add_argument("-o", "--output", help="Optional output file path.")
    args = parser.parse_args()

    if args.mode == "encrypt":
        result = encrypt_file(args.input, args.password, args.output)
    else:
        result = decrypt_file(args.input, args.password, args.output)

    print(result)
