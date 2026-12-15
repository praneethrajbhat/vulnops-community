"""add soft delete + retention to uploads

Revision ID: 501bc7092bba
Revises: 3e0f77dfd4b0
Create Date: 2026-04-28 17:01:11.186693

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '501bc7092bba'
down_revision = '3e0f77dfd4b0'
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
