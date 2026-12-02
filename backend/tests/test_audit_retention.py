"""Isolated tests for bounded security audit retention."""

from datetime import datetime, timedelta, UTC

import pytest
import pytest_asyncio

from sqlalchemy import select
from sqlalchemy.ext.asyncio import (
    create_async_engine,
    async_sessionmaker,
)

from app.models.audit_event import AuditEvent
from app.core.security.audit_retention import (
    apply_audit_retention,
)


NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


@pytest_asyncio.fixture
async def factory():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:"
    )

    try:
        async with engine.begin() as connection:
            await connection.run_sync(
                AuditEvent.__table__.create
            )

        yield async_sessionmaker(
            engine,
            expire_on_commit=False,
        )

    finally:
        await engine.dispose()


async def seed(factory, ages):
    async with factory() as session:
        for age in ages:
            session.add(
                AuditEvent(
                    action="auth.login",
                    outcome="success",
                    created_at=NOW - timedelta(days=age),
                    reason=f"test_age_{age}",
                )
            )

        await session.commit()


async def remaining(factory):
    async with factory() as session:
        result = await session.execute(
            select(AuditEvent.reason)
        )

        return set(result.scalars().all())


@pytest.mark.asyncio
async def test_empty_database(factory):
    result = await apply_audit_retention(
        factory, now=NOW
    )

    assert result.eligible == 0
    assert result.deleted == 0
    assert result.dry_run is True


@pytest.mark.asyncio
async def test_dry_run_preserves_records(factory):
    await seed(factory, [120, 100, 30, 1])

    result = await apply_audit_retention(
        factory, now=NOW
    )

    assert result.eligible == 2
    assert result.deleted == 0
    assert len(await remaining(factory)) == 4


@pytest.mark.asyncio
async def test_cleanup_removes_only_expired(factory):
    await seed(factory, [120, 100, 30, 1])

    result = await apply_audit_retention(
        factory,
        now=NOW,
        dry_run=False,
    )

    assert result.eligible == 2
    assert result.deleted == 2

    assert await remaining(factory) == {
        "test_age_30",
        "test_age_1",
    }


@pytest.mark.asyncio
async def test_exact_cutoff_preserved(factory):
    await seed(factory, [91, 90, 89])

    result = await apply_audit_retention(
        factory,
        now=NOW,
        dry_run=False,
    )

    assert result.deleted == 1

    assert await remaining(factory) == {
        "test_age_90",
        "test_age_89",
    }


@pytest.mark.asyncio
async def test_oldest_records_deleted_first(factory):
    await seed(factory, [91, 150, 120, 1])

    result = await apply_audit_retention(
        factory,
        now=NOW,
        batch_size=2,
        dry_run=False,
    )

    assert result.eligible == 3
    assert result.deleted == 2

    assert await remaining(factory) == {
        "test_age_91",
        "test_age_1",
    }


@pytest.mark.asyncio
async def test_repeated_cleanup(factory):
    await seed(factory, [150, 120, 100, 1])

    first = await apply_audit_retention(
        factory,
        now=NOW,
        batch_size=2,
        dry_run=False,
    )

    second = await apply_audit_retention(
        factory,
        now=NOW,
        batch_size=2,
        dry_run=False,
    )

    third = await apply_audit_retention(
        factory,
        now=NOW,
        batch_size=2,
        dry_run=False,
    )

    assert first.deleted == 2
    assert second.deleted == 1
    assert third.deleted == 0

    assert await remaining(factory) == {
        "test_age_1",
    }


@pytest.mark.asyncio
async def test_custom_retention_period(factory):
    await seed(factory, [120, 61, 60, 59])

    result = await apply_audit_retention(
        factory,
        now=NOW,
        retention_days=60,
        dry_run=False,
    )

    assert result.deleted == 2

    assert await remaining(factory) == {
        "test_age_60",
        "test_age_59",
    }


@pytest.mark.asyncio
async def test_no_expired_records(factory):
    await seed(factory, [1, 10, 30])

    result = await apply_audit_retention(
        factory,
        now=NOW,
        dry_run=False,
    )

    assert result.eligible == 0
    assert result.deleted == 0
    assert len(await remaining(factory)) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("days", [-1, 0, 29, 3651])
async def test_invalid_retention_period(factory, days):
    with pytest.raises(ValueError):
        await apply_audit_retention(
            factory,
            retention_days=days,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [-1, 0, 5001])
async def test_invalid_batch_size(factory, size):
    with pytest.raises(ValueError):
        await apply_audit_retention(
            factory,
            batch_size=size,
        )


@pytest.mark.asyncio
async def test_naive_timestamp_rejected(factory):
    with pytest.raises(ValueError):
        await apply_audit_retention(
            factory,
            now=datetime(2026, 12, 2),
        )
