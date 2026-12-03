"""Registered infrastructure owned by an AEGIS-AI user."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    Index,
    UniqueConstraint,
)
from sqlmodel import Field

from app.models.base import TimestampedModel


class DataSource(TimestampedModel, table=True):
    """Authorized infrastructure and connector identity."""

    __tablename__ = "data_sources"

    __table_args__ = (
        Index("idx_data_sources_owner", "owner_id"),
        UniqueConstraint(
            "integration_key_hash",
            name="uq_data_sources_key_hash",
        ),
        CheckConstraint(
            "source_type IN ('nginx', 'custom')",
            name="ck_data_sources_type",
        ),
    )

    owner_id: UUID = Field(
        foreign_key="users.id",
        ondelete="RESTRICT",
        nullable=False,
    )

    name: str = Field(
        max_length=120,
        nullable=False,
    )

    hostname: str = Field(
        max_length=253,
        nullable=False,
    )

    source_type: str = Field(
        default="nginx",
        max_length=20,
        nullable=False,
    )

    integration_key_hash: str | None = Field(
        default=None,
        max_length=64,
        repr=False,
    )

    is_active: bool = Field(default=True)

    last_seen_at: datetime | None = Field(
        default=None,
        sa_column=Column(
            DateTime(timezone=True),
            nullable=True,
        ),
    )
