"""Store bounded scanner detail on each vulnerability finding.

Revision ID: e8a7c5d2b193
Revises: d5f7b9c1e326
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "e8a7c5d2b193"
down_revision = "d5f7b9c1e326"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("vm_findings", sa.Column("scanner_detail", JSONB(), nullable=True))


def downgrade():
    op.drop_column("vm_findings", "scanner_detail")
