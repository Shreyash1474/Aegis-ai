import pytest

from app.core.security.passwords import (
    hash_password,
    verify_password,
    validate_password,
    needs_rehash,
)

PASSWORD = "Aegis-Test-Password-2026!"


def test_argon2id_hash():
    hashed = hash_password(PASSWORD)
    assert hashed.startswith("$argon2id$")
    assert PASSWORD not in hashed


def test_correct_password():
    assert verify_password(PASSWORD, hash_password(PASSWORD))


def test_wrong_password():
    assert not verify_password(
        "incorrect-password",
        hash_password(PASSWORD),
    )


def test_unique_salts():
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


def test_short_password():
    with pytest.raises(ValueError):
        hash_password("short")


def test_long_password():
    with pytest.raises(ValueError):
        hash_password("a" * 129)


def test_invalid_hash():
    assert not verify_password(PASSWORD, "invalid-hash")


def test_empty_password():
    assert not verify_password("", hash_password(PASSWORD))


def test_oversized_verification():
    assert not verify_password(
        "a" * 129,
        hash_password(PASSWORD),
    )


def test_current_hash_parameters():
    assert not needs_rehash(hash_password(PASSWORD))


@pytest.mark.parametrize("length", [12, 128])
def test_valid_password_boundaries(length):
    validate_password("a" * length)
