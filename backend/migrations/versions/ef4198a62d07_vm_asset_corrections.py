"""Add scoped asset presentation corrections without altering scanner data.

Revision ID: ef4198a62d07
Revises: ed83fc290b61
"""
from alembic import op
import sqlalchemy as sa

revision = "ef4198a62d07"
down_revision = "ed83fc290b61"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "vm_asset_corrections",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("asset_id", sa.String(), sa.ForeignKey("vm_assets.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("tenant_id", sa.String(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("estate_id", sa.String(), sa.ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False),
        sa.Column("display_name", sa.String(255), nullable=True),
        sa.Column("host_type", sa.String(1), nullable=True),
        sa.Column("reason", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    op.drop_table("vm_asset_corrections")
