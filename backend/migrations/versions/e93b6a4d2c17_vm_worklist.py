"""Add server worklist status, notes and trim rules.

Revision ID: e93b6a4d2c17
Revises: e8a7c5d2b193
"""
from alembic import op
import sqlalchemy as sa

revision = "e93b6a4d2c17"
down_revision = "e8a7c5d2b193"
branch_labels = None
depends_on = None


def _scope():
    return (
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("asset_id", sa.String(), sa.ForeignKey("vm_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tenant_id", sa.String(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("estate_id", sa.String(), sa.ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def upgrade():
    op.create_table("vm_worklist_servers", *_scope(),
                    sa.Column("status", sa.String(20), nullable=False),
                    sa.Column("note", sa.Text(), nullable=False),
                    sa.UniqueConstraint("asset_id"))
    op.create_table("vm_worklist_trims", *_scope(),
                    sa.Column("finding_ref", sa.String(100), nullable=False),
                    sa.Column("reason", sa.String(30), nullable=False),
                    sa.UniqueConstraint("asset_id", "finding_ref", name="uq_vm_worklist_trim_scope"))


def downgrade():
    op.drop_table("vm_worklist_trims")
    op.drop_table("vm_worklist_servers")
