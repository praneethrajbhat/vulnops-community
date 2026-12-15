"""Addendum 2: per-finding severity, tracker mark-to-untrack, server fix ownership register

Revision ID: d5f7b9c1e326
Revises: c4e6a8b0d215
Create Date: 2026-11-04

Additive only:
- vm_findings.severity (nullable; NULL = the plugin's severity, so older uploads are unchanged)
- vuln_tracker.mark_untrack BOOLEAN NOT NULL DEFAULT false
- new table vm_acct_rows
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = 'd5f7b9c1e326'
down_revision = 'c4e6a8b0d215'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('vm_findings', sa.Column('severity', sa.String(length=10), nullable=True))
    op.add_column('vuln_tracker', sa.Column('mark_untrack', sa.Boolean(), nullable=False,
                                            server_default=sa.text('false')))
    op.create_table(
        'vm_acct_rows',
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('sheet', sa.String(length=1), nullable=False),
        sa.Column('tenant_label', sa.String(length=40), nullable=False),
        sa.Column('plugin_id', sa.String(length=16), nullable=False),
        sa.Column('name', sa.String(length=512), nullable=False),
        sa.Column('severity', sa.String(length=10), nullable=False),
        sa.Column('devices', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"),
                  nullable=False),
        sa.Column('disposition', sa.String(length=255), nullable=False),
        sa.Column('notes', sa.Text(), nullable=False),
        sa.Column('extra', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"),
                  nullable=False),
        sa.Column('order', sa.Integer(), nullable=False),
        sa.Column('created_by', sa.String(), nullable=True),
        sa.Column('updated_by', sa.String(), nullable=True),
        sa.Column('log', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"),
                  nullable=False),
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['updated_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_vm_acct_rows_tenant', 'vm_acct_rows', ['tenant_id'])


def downgrade() -> None:
    op.drop_index('ix_vm_acct_rows_tenant', table_name='vm_acct_rows')
    op.drop_table('vm_acct_rows')
    op.drop_column('vuln_tracker', 'mark_untrack')
    op.drop_column('vm_findings', 'severity')
