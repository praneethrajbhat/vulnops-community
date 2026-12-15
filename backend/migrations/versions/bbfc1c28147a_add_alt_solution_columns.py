"""add_alt_solution_columns

Revision ID: bbfc1c28147a
Revises: 501bc7092bba
Create Date: 2026-05-06

"""
from alembic import op
import sqlalchemy as sa

revision = 'bbfc1c28147a'
down_revision = '501bc7092bba'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('vulnerability_findings', sa.Column('alternative_solution', sa.Text(), nullable=True))
    op.add_column('vulnerability_findings', sa.Column('alt_solution_status', sa.String(20), nullable=False, server_default='pending'))
    op.add_column('vulnerability_findings', sa.Column('alt_solution_validated', sa.Boolean(), nullable=True))


def downgrade() -> None:
    op.drop_column('vulnerability_findings', 'alt_solution_validated')
    op.drop_column('vulnerability_findings', 'alt_solution_status')
    op.drop_column('vulnerability_findings', 'alternative_solution')
