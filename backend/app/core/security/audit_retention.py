"""Bounded retention operations for security audit records."""

from dataclasses import dataclass
from datetime import datetime, timedelta, UTC

from sqlalchemy import delete, func, select

from app.models.audit_event import AuditEvent


@dataclass(frozen=True, slots=True)
class RetentionResult:
    cutoff: datetime
    eligible: int
    deleted: int
    dry_run: bool


async def apply_audit_retention(
    session_factory,
    *,
    retention_days: int = 90,
    batch_size: int = 1000,
    dry_run: bool = True,
    now: datetime | None = None,
) -> RetentionResult:
    """Inspect or delete a bounded batch of expired audit records."""

    if not 30 <= retention_days <= 3650:
        raise ValueError("Invalid audit retention period")

    if not 1 <= batch_size <= 5000:
        raise ValueError("Invalid audit retention batch size")

    current_time = now or datetime.now(UTC)

    if current_time.utcoffset() is None:
        raise ValueError("Retention timestamp must be timezone-aware")

    cutoff = current_time.astimezone(UTC) - timedelta(
        days=retention_days
    )

    async with session_factory() as session:
        eligible = await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.created_at < cutoff)
        )

        eligible = int(eligible or 0)

        if dry_run or eligible == 0:
            return RetentionResult(
                cutoff=cutoff,
                eligible=eligible,
                deleted=0,
                dry_run=dry_run,
            )

        candidates = (
            select(AuditEvent.id)
            .where(AuditEvent.created_at < cutoff)
            .order_by(
                AuditEvent.created_at.asc(),
                AuditEvent.id.asc(),
            )
            .limit(batch_size)
        )

        statement = (
            delete(AuditEvent)
            .where(
                AuditEvent.id.in_(candidates),
                AuditEvent.created_at < cutoff,
            )
            .returning(AuditEvent.id)
        )

        result = await session.execute(statement)
        deleted = len(result.scalars().all())

        await session.commit()

        return RetentionResult(
            cutoff=cutoff,
            eligible=eligible,
            deleted=deleted,
            dry_run=False,
        )
