"""Regression tests for audit resource protection."""

from unittest.mock import AsyncMock

import pytest
from redis.exceptions import RedisError

from app.core.security.audit import (
    AuditAction,
    AuditOutcome,
    AuditReason,
)
from app.core.security.audit_guard import (
    AUDIT_GLOBAL_KEY,
    AUDIT_METRICS_KEY,
    get_audit_suppression_metrics,
    AUDIT_DUPLICATE_PREFIX,
    allow_audit_write,
)


async def check_write(redis, **overrides):
    arguments = {
        "action": AuditAction.LOGIN,
        "outcome": AuditOutcome.FAILURE,
        "source_ip": "192.0.2.10",
        "reason": AuditReason.INVALID_CREDENTIALS,
    }

    arguments.update(overrides)

    return await allow_audit_write(redis, **arguments)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome",
    [AuditOutcome.SUCCESS, AuditOutcome.ACCEPTED],
)
async def test_important_events_preserved(outcome):
    redis = AsyncMock()

    assert await check_write(redis, outcome=outcome)
    redis.eval.assert_not_awaited()


@pytest.mark.asyncio
async def test_first_event_allowed():
    redis = AsyncMock()
    redis.eval.return_value = 1

    assert await check_write(redis)


@pytest.mark.asyncio
async def test_duplicate_or_limit_rejected():
    redis = AsyncMock()
    redis.eval.return_value = 0

    assert not await check_write(redis)


@pytest.mark.asyncio
async def test_missing_redis():
    assert not await check_write(None)


@pytest.mark.asyncio
async def test_redis_failure():
    redis = AsyncMock()
    redis.eval.side_effect = RedisError("Unavailable")

    assert not await check_write(redis)


@pytest.mark.asyncio
async def test_redis_timeout():
    redis = AsyncMock()
    redis.eval.side_effect = TimeoutError()

    assert not await check_write(redis)


@pytest.mark.asyncio
async def test_success_preserved_without_redis():
    assert await check_write(
        None,
        outcome=AuditOutcome.SUCCESS,
    )


@pytest.mark.asyncio
async def test_normalized_ip_fingerprint():
    redis = AsyncMock()
    redis.eval.return_value = 1

    await check_write(redis, source_ip="192.0.2.10")
    first = redis.eval.call_args.args[3]

    await check_write(
        redis,
        source_ip="::ffff:192.0.2.10",
    )
    second = redis.eval.call_args.args[3]

    assert first == second
    assert first.startswith(AUDIT_DUPLICATE_PREFIX)


@pytest.mark.asyncio
async def test_different_sources():
    redis = AsyncMock()
    redis.eval.return_value = 1

    await check_write(redis, source_ip="192.0.2.10")
    first = redis.eval.call_args.args[3]

    await check_write(redis, source_ip="192.0.2.11")
    second = redis.eval.call_args.args[3]

    assert first != second


@pytest.mark.asyncio
async def test_different_reasons():
    redis = AsyncMock()
    redis.eval.return_value = 1

    await check_write(redis)
    first = redis.eval.call_args.args[3]

    await check_write(
        redis,
        reason=AuditReason.RATE_LIMITED,
    )
    second = redis.eval.call_args.args[3]

    assert first != second


@pytest.mark.asyncio
async def test_global_limit_configuration():
    redis = AsyncMock()
    redis.eval.return_value = 1

    await check_write(redis)

    arguments = redis.eval.call_args.args

    assert arguments[1] == 3
    assert arguments[2] == AUDIT_GLOBAL_KEY
    assert arguments[4] == AUDIT_METRICS_KEY
    assert arguments[5:] == (120, 60, 30)


@pytest.mark.asyncio
async def test_empty_suppression_metrics():
    redis = AsyncMock()
    redis.hgetall.return_value = {}

    assert await get_audit_suppression_metrics(redis) == {
        "duplicates": 0,
        "rate_limited": 0,
        "total_suppressed": 0,
    }


@pytest.mark.asyncio
async def test_suppression_metrics_totals():
    redis = AsyncMock()

    redis.hgetall.return_value = {
        "duplicates": "40",
        "rate_limited": "20",
    }

    assert await get_audit_suppression_metrics(redis) == {
        "duplicates": 40,
        "rate_limited": 20,
        "total_suppressed": 60,
    }

    redis.hgetall.assert_awaited_once_with(
        AUDIT_METRICS_KEY
    )


@pytest.mark.asyncio
async def test_metrics_without_redis():
    assert await get_audit_suppression_metrics(None) is None


@pytest.mark.asyncio
async def test_metrics_redis_failure():
    redis = AsyncMock()
    redis.hgetall.side_effect = RedisError("Unavailable")

    assert await get_audit_suppression_metrics(redis) is None


@pytest.mark.asyncio
async def test_metrics_timeout():
    redis = AsyncMock()
    redis.hgetall.side_effect = TimeoutError()

    assert await get_audit_suppression_metrics(redis) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["invalid", "-1"])
async def test_invalid_metrics(value):
    redis = AsyncMock()

    redis.hgetall.return_value = {
        "duplicates": value,
    }

    assert await get_audit_suppression_metrics(redis) is None
