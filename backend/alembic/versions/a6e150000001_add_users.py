"""Add AEGIS-AI user accounts.

Revision ID: a6e150000001
Revises: 65c8ac60f6f6
"""

from alembic import op
import sqlalchemy as sa


revision = "a6e150000001"
down_revision = "65c8ac60f6f6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "username",
            sa.String(64),
            nullable=False,
        ),
        sa.Column(
            "password_hash",
            sa.String(512),
            nullable=False,
        ),
        sa.Column(
            "role",
            sa.String(16),
            nullable=False,
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "username",
            name="uq_users_username",
        ),
        sa.CheckConstraint(
            "role IN ('admin', 'analyst', 'demo')",
            name="ck_users_role",
        ),
        sa.CheckConstraint(
            "username = lower(username)",
            name="ck_users_username_lowercase",
        ),
    )


def downgrade() -> None:
    op.drop_table("users")
