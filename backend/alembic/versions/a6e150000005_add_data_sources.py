"""Add infrastructure data sources and threat ownership."""

from alembic import op
import sqlalchemy as sa

revision = "a6e150000005"
down_revision = "a6e150000004"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "data_sources",
        sa.Column(
            "id",
            sa.Uuid(),
            primary_key=True,
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "owner_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "name",
            sa.String(120),
            nullable=False,
        ),
        sa.Column(
            "hostname",
            sa.String(253),
            nullable=False,
        ),
        sa.Column(
            "source_type",
            sa.String(20),
            nullable=False,
        ),
        sa.Column(
            "integration_key_hash",
            sa.String(64),
            nullable=True,
        ),
        sa.Column(
            "is_active",
            sa.Boolean(),
            server_default=sa.true(),
            nullable=False,
        ),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.UniqueConstraint(
            "integration_key_hash",
            name="uq_data_sources_key_hash",
        ),
        sa.CheckConstraint(
            "source_type IN ('nginx', 'custom')",
            name="ck_data_sources_type",
        ),
    )

    op.create_index(
        "idx_data_sources_owner",
        "data_sources",
        ["owner_id"],
    )

    op.add_column(
        "threat_events",
        sa.Column(
            "data_source_id",
            sa.Uuid(),
            nullable=True,
        ),
    )

    op.create_foreign_key(
        "fk_threat_events_data_source",
        "threat_events",
        "data_sources",
        ["data_source_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    op.create_index(
        "idx_threat_events_source_created",
        "threat_events",
        ["data_source_id", "created_at"],
    )


def downgrade():
    op.drop_index(
        "idx_threat_events_source_created",
        table_name="threat_events",
    )

    op.drop_constraint(
        "fk_threat_events_data_source",
        "threat_events",
        type_="foreignkey",
    )

    op.drop_column("threat_events", "data_source_id")

    op.drop_index(
        "idx_data_sources_owner",
        table_name="data_sources",
    )

    op.drop_table("data_sources")
