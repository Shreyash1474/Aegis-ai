"""Secure infrastructure integration credentials."""

import hashlib
import re
import secrets

KEY_PREFIX = "aegis_src_"

KEY_PATTERN = re.compile(
    r"aegis_src_[A-Za-z0-9_-]{43}"
)


def generate_integration_key() -> str:
    """Generate a high-entropy connector credential."""

    return KEY_PREFIX + secrets.token_urlsafe(32)


def hash_integration_key(key: str) -> str:
    """Validate and hash an integration credential."""

    if not isinstance(key, str):
        raise ValueError("Invalid integration credential")

    if KEY_PATTERN.fullmatch(key) is None:
        raise ValueError("Invalid integration credential")

    return hashlib.sha256(
        key.encode("ascii")
    ).hexdigest()
