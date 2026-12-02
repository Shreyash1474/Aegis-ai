"""Regression tests for generation-aware sessions."""

import json
from uuid import uuid4

import pytest
from fakeredis.aioredis import FakeRedis

from app.core.security.sessions import (
    SESSION_TTL_SECONDS,
    create_session,
    get_session_identity,
    get_session_user,
    revoke_session,
    session_key,
)


@pytest.mark.asyncio
async def test_session_identity():
    async with FakeRedis() as redis:
        user_id = uuid4()
        token = await create_session(redis, user_id, 1)

        identity = await get_session_identity(redis, token)

        assert identity is not None
        assert identity.user_id == user_id
        assert identity.generation == 1
        assert await get_session_user(redis, token) == user_id


@pytest.mark.asyncio
async def test_session_generation_preserved():
    async with FakeRedis() as redis:
        user_id = uuid4()

        old = await create_session(redis, user_id, 1)
        new = await create_session(redis, user_id, 3)

        assert old != new

        old_identity = await get_session_identity(redis, old)
        new_identity = await get_session_identity(redis, new)

        assert old_identity.generation == 1
        assert new_identity.generation == 3


@pytest.mark.asyncio
async def test_session_revocation():
    async with FakeRedis() as redis:
        token = await create_session(redis, uuid4(), 1)

        await revoke_session(redis, token)

        assert await get_session_identity(redis, token) is None


@pytest.mark.asyncio
async def test_session_expiration():
    async with FakeRedis() as redis:
        token = await create_session(redis, uuid4(), 1)

        ttl = await redis.ttl(session_key(token))

        assert 0 < ttl <= SESSION_TTL_SECONDS

        await redis.expire(session_key(token), 0)

        assert await get_session_identity(redis, token) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token",
    ["", "invalid", "a" * 42, "a" * 44, "/" * 43],
)
async def test_invalid_tokens(token):
    async with FakeRedis() as redis:
        assert await get_session_identity(redis, token) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "generation",
    [0, -1, True, None, "1", 1.5],
)
async def test_invalid_generation(generation):
    async with FakeRedis() as redis:
        token = await create_session(redis, uuid4(), 1)

        await redis.set(
            session_key(token),
            json.dumps({
                "user_id": str(uuid4()),
                "generation": generation,
            }),
        )

        assert await get_session_identity(redis, token) is None


@pytest.mark.asyncio
async def test_legacy_session_payload_rejected():
    async with FakeRedis() as redis:
        token = await create_session(redis, uuid4(), 1)

        await redis.set(
            session_key(token),
            json.dumps({"user_id": str(uuid4())}),
        )

        assert await get_session_identity(redis, token) is None


@pytest.mark.asyncio
async def test_corrupted_session_rejected():
    async with FakeRedis() as redis:
        token = await create_session(redis, uuid4(), 1)

        await redis.set(session_key(token), "invalid-json")

        assert await get_session_identity(redis, token) is None
