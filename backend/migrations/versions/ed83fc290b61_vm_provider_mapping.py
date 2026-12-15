"""Add explicit provider mappings and resumable job checkpoints.

Revision ID: ed83fc290b61
Revises: ec94ba120d35
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "ed83fc290b61"
down_revision = "ec94ba120d35"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("vm_connections", sa.Column("provider_mapping", JSONB(), nullable=True))
    op.add_column("vm_integration_jobs", sa.Column("provider_checkpoint", JSONB(), nullable=True))
    op.add_column("vm_integration_jobs", sa.Column("failure_count", sa.Integer(), nullable=False, server_default="0"))


def downgrade():
    op.drop_column("vm_integration_jobs", "failure_count")
    op.drop_column("vm_integration_jobs", "provider_checkpoint")
    op.drop_column("vm_connections", "provider_mapping")
