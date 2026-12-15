"""add_mitre_mapping_to_intel_findings
Revision ID: 3b76c15ebe94
Revises: ad946287fb31
Create Date: 2026-04-26
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = '3b76c15ebe94'
down_revision = 'ad946287fb31'
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.add_column('intel_findings', sa.Column('mitre_mapping', JSONB, nullable=True))

def downgrade() -> None:
    op.drop_column('intel_findings', 'mitre_mapping')
