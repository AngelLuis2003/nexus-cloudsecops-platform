"""Create the initial NEXUS database schema.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-14
"""

from alembic import op
import sqlalchemy as sa


revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "nexus_records",
        sa.Column("module", sa.String(length=40), nullable=False),
        sa.Column("record_id", sa.String(length=80), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("module", "record_id"),
    )

    op.create_table(
        "nexus_users",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=30), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_nexus_users_email",
        "nexus_users",
        ["email"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_nexus_users_email", table_name="nexus_users")
    op.drop_table("nexus_users")
    op.drop_table("nexus_records")
