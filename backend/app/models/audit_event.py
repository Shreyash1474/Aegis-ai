"""Security audit records for AEGIS-AI."""

from uuid import UUID

from sqlalchemy import CheckConstraint, Index
from sqlmodel import Field

from app.models.base import TimestampedModel


class AuditEvent(TimestampedModel, table=True):
    """Persistent security-sensitive platform activity."""

    __tablename__ = "audit_events"

    __table_args__ = (
        CheckConstraint(
            "outcome IN ('success', 'failure', 'denied', 'accepted')",
            name="ck_audit_events_outcome",
        ),
        Index("ix_audit_events_created_at", "created_at"),
        Index("ix_audit_events_actor_id", "actor_id"),
        Index("ix_audit_events_action", "action"),
    )

    actor_id: UUID | None = Field(default=None)

    action: str = Field(
        max_length=64,
        nullable=False,
    )

    outcome: str = Field(
        max_length=16,
        nullable=False,
    )

    source_ip: str | None = Field(
        default=None,
        max_length=45,
    )

    resource_type: str | None = Field(
        default=None,
        max_length=64,
    )

    resource_id: str | None = Field(
        default=None,
        max_length=128,
    )

    reason: str | None = Field(
        default=None,
        max_length=64,
    )
