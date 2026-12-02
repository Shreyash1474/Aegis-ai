"""Isolated HTTP registration security tests."""

import pytest
import httpx

from fastapi import FastAPI
from fakeredis.aioredis import FakeRedis
from sqlalchemy.ext.asyncio import (
    create_async_engine,
    async_sessionmaker,
)

from app.api import registration
from app.api.deps import get_session
from app.models.user import User
from app.core.security.accounts import find_user


@pytest.fixture
async def registration_env(monkeypatch, tmp_path):
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{tmp_path / 'registration.db'}"
    )

    async with engine.begin() as conn:
        await conn.run_sync(User.__table__.create)

    factory = async_sessionmaker(
        engine,
        expire_on_commit=False,
    )

    redis = FakeRedis(decode_responses=True)

    async def session_override():
        async with factory() as session:
            yield session

    monkeypatch.setattr(
        registration.settings,
        "registration_enabled",
        True,
    )

    monkeypatch.setattr(
        registration.settings,
        "registration_rate_limit",
        5,
    )

    monkeypatch.setattr(
        registration,
        "require_redis",
        lambda: redis,
    )

    app = FastAPI()
    app.include_router(registration.router)
    app.dependency_overrides[get_session] = session_override

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            headers={"Origin": "http://testserver"},
        ) as client:
            yield client, factory
    finally:
        await redis.aclose()
        await engine.dispose()


def payload(**changes):
    data = {
        "full_name": "Synthetic Analyst",
        "email": "analyst@example.com",
        "username": "testanalyst",
        "password": "Synthetic-Test-Password-123!",
        "confirm_password": "Synthetic-Test-Password-123!",
    }

    data.update(changes)
    return data


async def test_successful_registration(registration_env):
    client, factory = registration_env

    response = await client.post(
        "/auth/register",
        json=payload(),
    )

    assert response.status_code == 201
    assert "set-cookie" not in response.headers
    assert response.headers["cache-control"] == "no-store"

    async with factory() as session:
        user = await find_user(session, "testanalyst")

        assert user is not None
        assert user.role == "analyst"
        assert user.is_active is False
        assert user.email_verified is False
        assert user.password_hash.startswith("$argon2id$")


async def test_duplicate_username(registration_env):
    client, _ = registration_env

    first = await client.post(
        "/auth/register",
        json=payload(),
    )

    assert first.status_code == 201

    second = await client.post(
        "/auth/register",
        json=payload(email="other@example.com"),
    )

    assert second.status_code == 409


async def test_duplicate_email(registration_env):
    client, _ = registration_env

    first = await client.post(
        "/auth/register",
        json=payload(),
    )

    assert first.status_code == 201

    second = await client.post(
        "/auth/register",
        json=payload(username="otheranalyst"),
    )

    assert second.status_code == 409


async def test_password_mismatch(registration_env):
    client, _ = registration_env

    response = await client.post(
        "/auth/register",
        json=payload(
            confirm_password="Different-Password-123!"
        ),
    )

    assert response.status_code == 400


async def test_role_injection(registration_env):
    client, _ = registration_env

    response = await client.post(
        "/auth/register",
        json=payload(role="admin"),
    )

    assert response.status_code == 422


async def test_cross_origin(registration_env):
    client, _ = registration_env

    response = await client.post(
        "/auth/register",
        json=payload(),
        headers={"Origin": "https://example.com"},
    )

    assert response.status_code == 403


async def test_registration_rate_limit(registration_env):
    client, _ = registration_env

    for i in range(5):
        response = await client.post(
            "/auth/register",
            json=payload(
                username=f"analyst{i}",
                email=f"analyst{i}@example.com",
            ),
        )

        assert response.status_code == 201

    response = await client.post(
        "/auth/register",
        json=payload(
            username="analyst6",
            email="analyst6@example.com",
        ),
    )

    assert response.status_code == 429
    assert response.headers["retry-after"] == "3600"


async def test_disabled_registration(
    registration_env,
    monkeypatch,
):
    client, _ = registration_env

    monkeypatch.setattr(
        registration.settings,
        "registration_enabled",
        False,
    )

    response = await client.post(
        "/auth/register",
        json=payload(),
    )

    assert response.status_code == 403
