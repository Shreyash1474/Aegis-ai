"""Add persistent account session generation."""

from alembic import op
import sqlalchemy as sa

revision = "a6e150000004"
down_revision = "a6e150000003"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "users",
        sa.Column(
            "session_generation",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("1"),
        ),
    )


def downgrade():
    op.drop_column("users", "session_generation")
