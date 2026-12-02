import pytest

from app.core.security.accounts import create_user
from app.core.security.authentication import verify_credentials

PASSWORD = "Aegis-Authentication-Test-2026!"


async def test_valid_credentials(db_session):
    user = await create_user(
        db_session, "test-admin", PASSWORD, "admin"
    )

    authenticated = await verify_credentials(
        db_session, "test-admin", PASSWORD
    )

    assert authenticated is not None
    assert authenticated.id == user.id


async def test_wrong_password(db_session):
    await create_user(
        db_session, "test-admin", PASSWORD
    )

    assert await verify_credentials(
        db_session, "test-admin", "wrong-password"
    ) is None


async def test_unknown_username(db_session):
    assert await verify_credentials(
        db_session, "unknown-user", PASSWORD
    ) is None


async def test_inactive_account(db_session):
    user = await create_user(
        db_session, "test-admin", PASSWORD
    )

    user.is_active = False
    await db_session.flush()

    assert await verify_credentials(
        db_session, "test-admin", PASSWORD
    ) is None


async def test_case_insensitive_username(db_session):
    await create_user(
        db_session, "test-admin", PASSWORD
    )

    assert await verify_credentials(
        db_session, "TEST-ADMIN", PASSWORD
    ) is not None


@pytest.mark.parametrize("password", ["", "a" * 129])
async def test_invalid_password(db_session, password):
    assert await verify_credentials(
        db_session, "test-admin", password
    ) is None


async def test_invalid_username(db_session):
    assert await verify_credentials(
        db_session, "invalid username", PASSWORD
    ) is None
