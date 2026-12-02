import pytest
from fakeredis.aioredis import FakeRedis

from app.core.alerts.notification_guard import (
    should_publish_alert,
)


@pytest.mark.asyncio
async def test_repeated_dos_notification():
    async with FakeRedis() as redis:
        args = (redis, "192.0.2.10", "HIGH", ["HTTP_DOS"])

        assert await should_publish_alert(*args)
        assert not await should_publish_alert(*args)


@pytest.mark.asyncio
async def test_different_sources():
    async with FakeRedis() as redis:
        for ip in ["192.0.2.10", "192.0.2.11"]:
            assert await should_publish_alert(
                redis, ip, "HIGH", ["HTTP_DOS"]
            )


@pytest.mark.asyncio
async def test_severity_escalation():
    async with FakeRedis() as redis:
        for severity in ["MEDIUM", "HIGH"]:
            assert await should_publish_alert(
                redis, "192.0.2.10", severity, ["HTTP_DOS"]
            )


@pytest.mark.asyncio
async def test_other_rules_unaffected():
    async with FakeRedis() as redis:
        for _ in range(3):
            assert await should_publish_alert(
                redis, "192.0.2.10", "HIGH", ["SQL_INJECTION"]
            )


@pytest.mark.asyncio
async def test_notification_expiration():
    async with FakeRedis() as redis:
        args = (redis, "192.0.2.10", "HIGH", ["HTTP_DOS"])

        assert await should_publish_alert(*args)

        keys = await redis.keys("aegis:notification:*")
        assert len(keys) == 1
        assert 0 < await redis.ttl(keys[0]) <= 60

        await redis.delete(keys[0])

        assert await should_publish_alert(*args)


@pytest.mark.asyncio
async def test_additional_attack_rule_not_suppressed():
    async with FakeRedis() as redis:
        assert await should_publish_alert(
            redis, "192.0.2.10", "HIGH", ["HTTP_DOS"]
        )

        assert await should_publish_alert(
            redis, "192.0.2.10", "HIGH",
            ["HTTP_DOS", "SQL_INJECTION"]
        )

        assert not await should_publish_alert(
            redis, "192.0.2.10", "HIGH",
            ["SQL_INJECTION", "HTTP_DOS"]
        )


@pytest.mark.asyncio
async def test_distributed_sources_deduplicated():
    async with FakeRedis() as redis:
        assert await should_publish_alert(
            redis, "192.0.2.1", "HIGH",
            ["HTTP_DDOS"], "/api"
        )

        assert not await should_publish_alert(
            redis, "192.0.2.2", "HIGH",
            ["HTTP_DDOS"], "/api"
        )


@pytest.mark.asyncio
async def test_distributed_targets_independent():
    async with FakeRedis() as redis:
        for path in ["/api", "/login"]:
            assert await should_publish_alert(
                redis, "192.0.2.1", "HIGH",
                ["HTTP_DDOS"], path
            )


@pytest.mark.asyncio
async def test_distributed_additional_attack():
    async with FakeRedis() as redis:
        assert await should_publish_alert(
            redis, "192.0.2.1", "HIGH",
            ["HTTP_DDOS"], "/api"
        )

        for ip in ["192.0.2.1", "192.0.2.2"]:
            assert await should_publish_alert(
                redis, ip, "HIGH",
                ["HTTP_DDOS", "SQL_INJECTION"], "/api"
            )


@pytest.mark.asyncio
async def test_dos_targets_independent():
    async with FakeRedis() as redis:
        for path in ["/api", "/login"]:
            assert await should_publish_alert(
                redis, "192.0.2.1", "HIGH",
                ["HTTP_DOS"], path
            )
