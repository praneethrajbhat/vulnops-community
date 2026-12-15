"""add custom patterns table

Revision ID: b86c8642a149
Revises: b4c5d6e7f8a9
Create Date: 2026-05-15
"""
from alembic import op
import sqlalchemy as sa

revision = "b86c8642a149"
down_revision = "b4c5d6e7f8a9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "custom_patterns",
        sa.Column("id", sa.String(), nullable=False),
        sa.Column("tenant_id", sa.String(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("slug", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("prompt_instructions", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "slug", name="uq_custom_patterns_tenant_slug"),
    )
    op.create_index("ix_custom_patterns_tenant_id", "custom_patterns", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_custom_patterns_tenant_id", table_name="custom_patterns")
    op.drop_table("custom_patterns")
