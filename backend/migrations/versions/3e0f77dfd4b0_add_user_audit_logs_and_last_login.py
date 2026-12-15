"""add_user_audit_logs_and_last_login

Revision ID: 3e0f77dfd4b0
Revises: 3b76c15ebe94
Create Date: 2026-04-28
"""
from alembic import op
import sqlalchemy as sa

revision = '3e0f77dfd4b0'
down_revision = '3b76c15ebe94'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        'user_audit_logs',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('user_id', sa.String(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('actor_id', sa.String(), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('action', sa.String(50), nullable=False),
        sa.Column('ip_address', sa.String(45), nullable=True),
        sa.Column('user_agent', sa.Text(), nullable=True),
        sa.Column('country', sa.String(100), nullable=True),
        sa.Column('city', sa.String(100), nullable=True),
        sa.Column('detail', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_user_audit_logs_user_id', 'user_audit_logs', ['user_id'])
    op.create_index('ix_user_audit_logs_action', 'user_audit_logs', ['action'])
    op.create_index('ix_user_audit_logs_created_at', 'user_audit_logs', ['created_at'])


def downgrade() -> None:
    op.drop_index('ix_user_audit_logs_created_at', 'user_audit_logs')
    op.drop_index('ix_user_audit_logs_action', 'user_audit_logs')
    op.drop_index('ix_user_audit_logs_user_id', 'user_audit_logs')
    op.drop_table('user_audit_logs')
    op.drop_column('users', 'last_login_at')
