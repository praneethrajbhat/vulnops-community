"""Vulnerability Manager Addendum 1: longer CVE lists, retention fix pins

Revision ID: a9c1e3f5b702
Revises: f7b2c4d6e801
Create Date: 2026-11-04

Additive / widening only:
- vm_plugins.cves VARCHAR(400) -> VARCHAR(8000). Increasing a varchar limit is
  a catalogue-only change in PostgreSQL (no table rewrite, no data change).
- new table vm_fix_pins (fix events preserved by retention deletes).
"""
from alembic import op
import sqlalchemy as sa

revision = 'a9c1e3f5b702'
down_revision = 'f7b2c4d6e801'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column('vm_plugins', 'cves', existing_type=sa.String(length=400), type_=sa.String(length=8000),
                    existing_nullable=True)
    op.create_table('vm_fix_pins',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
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
    sa.Column('reason', sa.String(length=255), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], name='vm_fix_pins_estate_id_fkey', ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='vm_fix_pins_tenant_id_fkey', ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('estate_id', 'finding_key', name='uq_vm_fix_pins_estate_key')
    )


def downgrade() -> None:
    op.drop_table('vm_fix_pins')
    op.alter_column('vm_plugins', 'cves', existing_type=sa.String(length=8000), type_=sa.String(length=400),
                    existing_nullable=True)
