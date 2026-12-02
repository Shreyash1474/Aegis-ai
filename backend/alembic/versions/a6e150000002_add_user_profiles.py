"""Add user registration profile fields."""

from alembic import op
import sqlalchemy as sa

revision = "a6e150000002"
down_revision = "a6e150000001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column(
            "full_name",
            sa.String(length=120),
            nullable=True,
        ),
    )

    op.add_column(
        "users",
        sa.Column(
            "email",
            sa.String(length=254),
            nullable=True,
        ),
    )

    op.add_column(
        "users",
        sa.Column(
            "email_verified",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )

    op.create_unique_constraint(
        "uq_users_email",
        "users",
        ["email"],
    )

    op.create_check_constraint(
        "ck_users_email_lowercase",
        "users",
        "email IS NULL OR email = lower(email)",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_users_email_lowercase",
        "users",
        type_="check",
    )

    op.drop_constraint(
        "uq_users_email",
        "users",
        type_="unique",
    )

    op.drop_column("users", "email_verified")
    op.drop_column("users", "email")
    op.drop_column("users", "full_name")
