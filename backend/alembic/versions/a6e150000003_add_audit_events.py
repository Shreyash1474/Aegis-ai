"""Add security audit event storage."""

from alembic import op
import sqlalchemy as sa

revision = "a6e150000003"
down_revision = "a6e150000002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("actor_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("source_ip", sa.String(45), nullable=True),
        sa.Column("resource_type", sa.String(64), nullable=True),
        sa.Column("resource_id", sa.String(128), nullable=True),
        sa.Column("reason", sa.String(64), nullable=True),
        sa.CheckConstraint(
            "outcome IN ('success', 'failure', 'denied', 'accepted')",
            name="ck_audit_events_outcome",
        ),
    )

    for column in ("created_at", "actor_id", "action"):
        op.create_index(
            f"ix_audit_events_{column}",
            "audit_events",
            [column],
        )


def downgrade() -> None:
    op.drop_table("audit_events")
