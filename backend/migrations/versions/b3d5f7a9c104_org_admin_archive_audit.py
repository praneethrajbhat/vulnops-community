"""Organisation & client management: archive columns and the admin audit log

Revision ID: b3d5f7a9c104
Revises: a9c1e3f5b702
Create Date: 2026-11-04

Additive only (no existing row is changed):
- tenants.archived_at / archived_by (nullable)
- client_estates.archived_at / archived_by (nullable)
- new table admin_audit_log (no foreign keys: tombstones outlive what they describe)
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = 'b3d5f7a9c104'
down_revision = 'a9c1e3f5b702'
branch_labels = None
depends_on = None


def upgrade() -> None:
    for t in ('tenants', 'client_estates'):
        op.add_column(t, sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True))
        op.add_column(t, sa.Column('archived_by', sa.String(), nullable=True))
    op.create_table('admin_audit_log',
    sa.Column('actor_id', sa.String(), nullable=True),
    sa.Column('actor_email', sa.String(length=255), nullable=True),
    sa.Column('action', sa.String(length=40), nullable=False),
    sa.Column('outcome', sa.String(length=20), nullable=False),
    sa.Column('targets', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('counts', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('detail', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'))
    op.create_index('ix_admin_audit_log_created_at', 'admin_audit_log', ['created_at'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_admin_audit_log_created_at', table_name='admin_audit_log')
    op.drop_table('admin_audit_log')
    for t in ('client_estates', 'tenants'):
        op.drop_column(t, 'archived_by')
        op.drop_column(t, 'archived_at')
