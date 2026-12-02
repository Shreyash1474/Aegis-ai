import pytest

from app.core.security.accounts import (
    create_user,
    find_user,
    normalize_username,
)
from app.core.security.passwords import verify_password

PASSWORD = "Aegis-Account-Test-2026!"


def test_username_normalization():
    assert normalize_username("  Admin.Test  ") == "admin.test"


@pytest.mark.parametrize(
    "username",
    ["", "ab", "a" * 65, "admin user", "admin@user"],
)
def test_invalid_username(username):
    with pytest.raises(ValueError):
        normalize_username(username)


@pytest.mark.parametrize("role", ["admin", "analyst", "demo"])
async def test_create_account(db_session, role):
    user = await create_user(
        db_session,
        f"test-{role}",
        PASSWORD,
        role,
    )

    assert user.id is not None
    assert user.role == role
    assert user.is_active
    assert user.password_hash != PASSWORD
    assert verify_password(PASSWORD, user.password_hash)


async def test_find_account(db_session):
    user = await create_user(
        db_session, "test-user", PASSWORD
    )

    found = await find_user(db_session, "TEST-USER")

    assert found is not None
    assert found.id == user.id


async def test_unknown_account(db_session):
    assert await find_user(
        db_session, "unknown-user"
    ) is None


async def test_duplicate_username(db_session):
    await create_user(
        db_session, "test-user", PASSWORD
    )

    with pytest.raises(ValueError):
        await create_user(
            db_session, "TEST-USER", PASSWORD
        )


async def test_invalid_role(db_session):
    with pytest.raises(ValueError):
        await create_user(
            db_session,
            "test-user",
            PASSWORD,
            "superuser",
        )


async def test_default_role(db_session):
    user = await create_user(
        db_session, "test-user", PASSWORD
    )

    assert user.role == "analyst"
