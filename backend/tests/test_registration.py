"""Registration security tests for AEGIS-AI."""

import pytest

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import (
    async_sessionmaker,
    create_async_engine,
)

from app.models.user import User
from app.schemas.auth import RegistrationRequest
from app.core.security.passwords import verify_password
from app.core.security.registration import (
    RegistrationConflict,
    normalize_email,
    normalize_full_name,
    register_account,
)


@pytest.fixture
async def registration_session():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:"
    )

    async with engine.begin() as conn:
        await conn.run_sync(User.__table__.create)

    factory = async_sessionmaker(
        engine,
        expire_on_commit=False,
    )

    try:
        async with factory() as session:
            yield session
    finally:
        await engine.dispose()


def registration_data(**changes):
    data = {
        "full_name": "Test Analyst",
        "email": "analyst@example.com",
        "username": "testanalyst",
        "password": "Synthetic-Test-Password-123!",
        "confirm_password": "Synthetic-Test-Password-123!",
    }

    data.update(changes)

    return RegistrationRequest(**data)


@pytest.mark.parametrize("email", [
    "invalid",
    "user@",
    "@example.com",
    "user@example",
    "user name@example.com",
    "user..name@example.com",
    "user@example..com",
])
def test_invalid_email(email):
    with pytest.raises(ValueError):
        normalize_email(email)


def test_email_normalization():
    assert normalize_email(
        " Analyst@Example.COM "
    ) == "analyst@example.com"


def test_name_normalization():
    assert normalize_full_name(
        "  Test   Analyst  "
    ) == "Test Analyst"


def test_empty_name():
    with pytest.raises(ValueError):
        normalize_full_name("   ")


def test_admin_role_injection_rejected():
    with pytest.raises(ValidationError):
        registration_data(role="admin")


def test_activation_injection_rejected():
    with pytest.raises(ValidationError):
        registration_data(is_active=True)


def test_verification_injection_rejected():
    with pytest.raises(ValidationError):
        registration_data(email_verified=True)


def test_short_password_rejected():
    with pytest.raises(ValidationError):
        registration_data(password="short")


async def test_password_mismatch(registration_session):
    with pytest.raises(ValueError, match="Passwords"):
        await register_account(
            registration_session,
            registration_data(
                confirm_password="Different-Password-123!"
            ),
        )


async def test_registration(registration_session):
    data = registration_data()

    user = await register_account(
        registration_session,
        data,
    )

    assert user.username == "testanalyst"
    assert user.full_name == "Test Analyst"
    assert user.email == "analyst@example.com"
    assert user.role == "analyst"
    assert user.email_verified is False
    assert user.is_active is False
    assert user.password_hash.startswith("$argon2id$")
    assert user.password_hash != data.password.get_secret_value()

    assert verify_password(
        data.password.get_secret_value(),
        user.password_hash,
    )


async def test_duplicate_username(registration_session):
    await register_account(
        registration_session,
        registration_data(),
    )

    with pytest.raises(RegistrationConflict):
        await register_account(
            registration_session,
            registration_data(
                username="TESTANALYST",
                email="other@example.com",
            ),
        )


async def test_duplicate_email(registration_session):
    await register_account(
        registration_session,
        registration_data(),
    )

    with pytest.raises(RegistrationConflict):
        await register_account(
            registration_session,
            registration_data(
                username="anotheranalyst",
                email="ANALYST@EXAMPLE.COM",
            ),
        )
