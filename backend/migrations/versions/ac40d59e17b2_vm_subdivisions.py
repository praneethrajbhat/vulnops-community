"""Add estate reporting configuration.

Revision ID: ac40d59e17b2
Revises: ef4198a62d07
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "ac40d59e17b2"
down_revision = "ef4198a62d07"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("client_estates", sa.Column("subdivision_config", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")))


def downgrade():
    op.drop_column("client_estates", "subdivision_config")
