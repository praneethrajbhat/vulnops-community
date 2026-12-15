"""Vulnerability Manager reporting: stored metrics, saved searches, ideas (P6/P7)

Revision ID: f7b2c4d6e801
Revises: e5a1f0c2b301
Create Date: 2026-11-04

Additive only: five new tables. vm_trend_points / vm_fix_events hold figures
derived from stored snapshots by the existing calculation code (rebuilt when
their inputs change, never edited by hand); vm_derived_state records which
inputs they were built from. vm_saved_searches and vm_ideas are new shared
lists. No existing table or row is changed.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = 'f7b2c4d6e801'
down_revision = 'e5a1f0c2b301'
branch_labels = None
depends_on = None

_TS = dict(nullable=False)


def _base():
    return [sa.Column('id', sa.String(), nullable=False),
            sa.Column('created_at', sa.DateTime(timezone=True), **_TS),
            sa.Column('updated_at', sa.DateTime(timezone=True), **_TS)]


def upgrade() -> None:
    op.create_table('vm_derived_state',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('inputs_key', sa.String(length=64), nullable=True),
    sa.Column('computed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('requested_key', sa.String(length=64), nullable=True),
    sa.Column('requested_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('seconds', sa.Float(), nullable=True),
    *_base(),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], name='vm_derived_state_estate_id_fkey', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='vm_derived_state_tenant_id_fkey', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('estate_id', name='uq_vm_derived_state_estate')
    )
    op.create_table('vm_trend_points',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('upload_id', sa.String(), nullable=False),
    sa.Column('variant', sa.String(length=1), nullable=False),
    sa.Column('week_ending', sa.Date(), nullable=False),
    sa.Column('data', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    *_base(),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], name='vm_trend_points_estate_id_fkey', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='vm_trend_points_tenant_id_fkey', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['upload_id'], ['vm_uploads.id'], name='vm_trend_points_upload_id_fkey', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_trend_points_estate', 'vm_trend_points', ['estate_id', 'variant', 'week_ending'], unique=False)
    op.create_table('vm_fix_events',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('variant', sa.String(length=1), nullable=False),
    sa.Column('finding_key', sa.String(length=80), nullable=False),
    sa.Column('plugin_id', sa.String(length=16), nullable=False),
    sa.Column('plugin_name', sa.String(length=512), nullable=False),
    sa.Column('asset_id', sa.String(), nullable=False),
    sa.Column('host', sa.String(length=255), nullable=False),
    sa.Column('severity', sa.String(length=10), nullable=False),
    sa.Column('host_type', sa.String(length=1), nullable=False),
    sa.Column('fixed_on', sa.Date(), nullable=False),
    sa.Column('kind', sa.String(length=10), nullable=False),
    sa.Column('time_to_fix', sa.Integer(), nullable=True),
    sa.Column('met', sa.Boolean(), nullable=True),
    *_base(),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], name='vm_fix_events_estate_id_fkey', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='vm_fix_events_tenant_id_fkey', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_fix_events_estate', 'vm_fix_events', ['estate_id', 'variant', 'fixed_on'], unique=False)
    op.create_table('vm_saved_searches',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('query', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('created_by', sa.String(), nullable=True),
    sa.Column('updated_by', sa.String(), nullable=True),
    *_base(),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], name='vm_saved_searches_created_by_fkey', ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='vm_saved_searches_tenant_id_fkey', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['updated_by'], ['users.id'], name='vm_saved_searches_updated_by_fkey', ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'name', name='uq_vm_saved_searches_name')
    )
    op.create_table('vm_ideas',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('title', sa.String(length=200), nullable=False),
    sa.Column('body', sa.Text(), nullable=True),
    sa.Column('status', sa.String(length=20), server_default='New', nullable=False),
    sa.Column('owner_id', sa.String(), nullable=True),
    sa.Column('created_by', sa.String(), nullable=True),
    *_base(),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], name='vm_ideas_created_by_fkey', ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['owner_id'], ['users.id'], name='vm_ideas_owner_id_fkey', ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='vm_ideas_tenant_id_fkey', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )


def downgrade() -> None:
    op.drop_table('vm_ideas')
    op.drop_table('vm_saved_searches')
    op.drop_index('ix_vm_fix_events_estate', table_name='vm_fix_events')
    op.drop_table('vm_fix_events')
    op.drop_index('ix_vm_trend_points_estate', table_name='vm_trend_points')
    op.drop_table('vm_trend_points')
    op.drop_table('vm_derived_state')
