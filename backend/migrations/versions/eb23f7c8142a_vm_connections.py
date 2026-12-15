"""Add tenant/estate-bound provider connections.

Revision ID: eb23f7c8142a
Revises: e93b6a4d2c17
"""
from alembic import op
import sqlalchemy as sa

revision = "eb23f7c8142a"
down_revision = "e93b6a4d2c17"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "vm_connections",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("tenant_id", sa.String(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("estate_id", sa.String(), sa.ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(20), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("source_account", sa.String(120), nullable=False),
        sa.Column("encrypted_credentials", sa.Text(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("last_test_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_test_status", sa.String(20), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("estate_id", "name", name="uq_vm_connection_estate_name"),
    )


def downgrade():
    op.drop_table("vm_connections")
