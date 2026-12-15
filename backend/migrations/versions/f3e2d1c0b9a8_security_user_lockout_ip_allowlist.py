"""security: user lockout and per-user ip allowlist

Revision ID: f3e2d1c0b9a8
Revises: bbfc1c28147a
Create Date: 2026-05-13

"""
from alembic import op
import sqlalchemy as sa

revision = 'f3e2d1c0b9a8'
down_revision = 'bbfc1c28147a'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('users', sa.Column('allowed_ips', sa.Text(), nullable=True))
    op.add_column('users', sa.Column('failed_login_count', sa.Integer(), nullable=False, server_default='0'))
    op.add_column('users', sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True))
    op.add_column('users', sa.Column('must_change_password', sa.Boolean(), nullable=False, server_default='false'))


def downgrade():
    op.drop_column('users', 'must_change_password')
    op.drop_column('users', 'locked_until')
    op.drop_column('users', 'failed_login_count')
    op.drop_column('users', 'allowed_ips')
