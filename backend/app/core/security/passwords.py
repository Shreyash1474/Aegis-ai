"""Secure password hashing and verification for AEGIS-AI."""

from argon2 import PasswordHasher, Type
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def validate_password(password: str) -> None:
    """Enforce password length requirements."""

    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            "Password must contain between 12 and 128 characters."
        )


def hash_password(password: str) -> str:
    """Generate a salted Argon2id password hash."""

    validate_password(password)
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password without exposing verification errors."""

    if not password or len(password) > MAX_PASSWORD_LENGTH:
        return False

    try:
        return _hasher.verify(password_hash, password)
    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
    ):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Identify hashes requiring updated security parameters."""

    return _hasher.check_needs_rehash(password_hash)
