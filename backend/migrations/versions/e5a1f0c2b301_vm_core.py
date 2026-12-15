"""Vulnerability Manager core schema (P1-P5)

Revision ID: e5a1f0c2b301
Revises: d4e8b2c6f301
Create Date: 2026-11-03

Additive only: new vm_* tables, client_estates, user_estate_access,
tenants.features (JSONB, default '{}') and nullable Vulnerability Manager
columns on vuln_tracker (+4 FKs, 1 index). Existing rows are not modified.
Estates are seeded by scripts/vm_seed_estates.py (data, not schema).
Generated with Alembic autogenerate, FK names added and reviewed by hand.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = 'e5a1f0c2b301'
down_revision = 'd4e8b2c6f301'
branch_labels = None
depends_on = None


def upgrade() -> None:
#
    op.create_table('client_estates',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('code', sa.String(length=16), nullable=False),
    sa.Column('name', sa.String(length=120), nullable=False),
    sa.Column('color', sa.String(length=16), nullable=False),
    sa.Column('sort_order', sa.Integer(), nullable=False),
    sa.Column('is_active', sa.Boolean(), nullable=False),
    sa.Column('asset_owner_tags', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('filename_hints', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('fingerprint', sa.Text(), nullable=True),
    sa.Column('fingerprint_week', sa.Date(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'code', name='uq_client_estates_tenant_code')
    )
    op.create_index('ix_client_estates_tenant_id', 'client_estates', ['tenant_id'], unique=False)
    op.create_table('vm_plugins',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('plugin_id', sa.String(length=16), nullable=False),
    sa.Column('name', sa.String(length=512), nullable=False),
    sa.Column('family', sa.String(length=256), nullable=True),
    sa.Column('severity', sa.String(length=10), nullable=False),
    sa.Column('cvss', sa.Float(), nullable=True),
    sa.Column('cvss_source', sa.String(length=2), nullable=True),
    sa.Column('vpr', sa.Float(), nullable=True),
    sa.Column('epss', sa.Float(), nullable=True),
    sa.Column('kev', sa.Boolean(), nullable=False),
    sa.Column('exploit', sa.Boolean(), nullable=False),
    sa.Column('patch_published', sa.Date(), nullable=True),
    sa.Column('unsupported', sa.Boolean(), nullable=False),
    sa.Column('cves', sa.String(length=400), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'plugin_id', name='uq_vm_plugins_tenant_plugin')
    )
    op.create_table('user_estate_access',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('user_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('access', sa.String(length=10), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'estate_id', name='uq_user_estate_access')
    )
    op.create_index('ix_user_estate_access_user_id', 'user_estate_access', ['user_id'], unique=False)
    op.create_table('vm_assets',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('tenable_asset_id', sa.String(length=64), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('short_key', sa.String(length=255), nullable=False),
    sa.Column('aliases', sa.String(length=300), nullable=True),
    sa.Column('host_type', sa.String(length=1), nullable=False),
    sa.Column('os', sa.String(length=255), nullable=True),
    sa.Column('ipv4', sa.String(length=64), nullable=True),
    sa.Column('fqdn', sa.String(length=255), nullable=True),
    sa.Column('asset_owner', sa.String(length=64), nullable=True),
    sa.Column('last_auth_scan', sa.Date(), nullable=True),
    sa.Column('last_licensed_scan', sa.Date(), nullable=True),
    sa.Column('last_upload_id', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('estate_id', 'tenable_asset_id', name='uq_vm_assets_estate_asset')
    )
    op.create_index('ix_vm_assets_tenant_ipv4', 'vm_assets', ['tenant_id', 'ipv4'], unique=False)
    op.create_index('ix_vm_assets_tenant_short_key', 'vm_assets', ['tenant_id', 'short_key'], unique=False)
    op.create_table('vm_change_log',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('entity_type', sa.String(length=40), nullable=False),
    sa.Column('entity_id', sa.String(), nullable=False),
    sa.Column('actor_id', sa.String(), nullable=True),
    sa.Column('action', sa.String(length=255), nullable=False),
    sa.Column('detail', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['actor_id'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_change_log_entity', 'vm_change_log', ['entity_type', 'entity_id'], unique=False)
    op.create_table('vm_device_exclusions',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('device_key', sa.String(length=255), nullable=False),
    sa.Column('match_text', sa.String(length=255), nullable=True),
    sa.Column('plugin_ids', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('effective_on', sa.Date(), nullable=False),
    sa.Column('until_week', sa.Date(), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('created_by', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_device_exclusions_estate_kind', 'vm_device_exclusions', ['estate_id', 'kind'], unique=False)
    op.create_table('vm_estate_rules',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('rule_type', sa.String(length=30), nullable=False),
    sa.Column('plugin_pattern', sa.String(length=255), nullable=True),
    sa.Column('host_pattern', sa.String(length=255), nullable=True),
    sa.Column('note', sa.Text(), nullable=True),
    sa.Column('created_by', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_table('vm_inventory_sources',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('label', sa.String(length=120), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=True),
    sa.Column('file_name', sa.String(length=500), nullable=False),
    sa.Column('is_current', sa.Boolean(), nullable=False),
    sa.Column('counts', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('imported_by', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['imported_by'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_inventory_sources_tenant_kind', 'vm_inventory_sources', ['tenant_id', 'kind'], unique=False)
    op.create_table('vm_risks',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('risk_code', sa.String(length=64), nullable=False),
    sa.Column('fields', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('created_by', sa.String(), nullable=True),
    sa.Column('updated_by', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['updated_by'], ['users.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'risk_code', name='uq_vm_risks_tenant_code')
    )
    op.create_table('vm_server_notes',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('device_key', sa.String(length=255), nullable=False),
    sa.Column('fields', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('updated_by', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['updated_by'], ['users.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'device_key', name='uq_vm_server_notes')
    )
    op.create_table('vm_upload_batches',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('week_ending', sa.Date(), nullable=False),
    sa.Column('status', sa.String(length=20), nullable=False),
    sa.Column('items', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('created_by', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.Column('committed_by', sa.String(), nullable=True),
    sa.Column('result', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.ForeignKeyConstraint(['committed_by'], ['users.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_upload_batches_tenant_id', 'vm_upload_batches', ['tenant_id'], unique=False)
    op.create_table('vm_uploads',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('week_ending', sa.Date(), nullable=False),
    sa.Column('file_name', sa.String(length=500), nullable=False),
    sa.Column('is_current', sa.Boolean(), nullable=False),
    sa.Column('replaces_upload_id', sa.String(), nullable=True),
    sa.Column('uploaded_by', sa.String(), nullable=True),
    sa.Column('batch_id', sa.String(), nullable=True),
    sa.Column('detection', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('warnings', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('counts', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['replaces_upload_id'], ['vm_uploads.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['uploaded_by'], ['users.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_uploads_tenant_estate_kind', 'vm_uploads', ['tenant_id', 'estate_id', 'kind', 'week_ending'], unique=False)
    op.create_index('uq_vm_uploads_current', 'vm_uploads', ['estate_id', 'kind', 'week_ending'], unique=True, postgresql_where=sa.text('is_current'))
    op.create_table('vm_findings',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('upload_id', sa.String(), nullable=False),
    sa.Column('asset_id', sa.String(), nullable=False),
    sa.Column('finding_key', sa.String(length=80), nullable=False),
    sa.Column('plugin_id', sa.String(length=16), nullable=False),
    sa.Column('state', sa.String(length=1), nullable=False),
    sa.Column('first_seen', sa.Date(), nullable=True),
    sa.Column('resurfaced', sa.Date(), nullable=True),
    sa.Column('last_fixed', sa.Date(), nullable=True),
    sa.Column('last_seen', sa.Date(), nullable=True),
    sa.Column('age_days', sa.Integer(), nullable=True),
    sa.Column('port', sa.String(length=32), nullable=True),
    sa.Column('risk_modified', sa.String(length=1), nullable=True),
    sa.Column('sla_start', sa.Date(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['asset_id'], ['vm_assets.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['upload_id'], ['vm_uploads.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_findings_asset', 'vm_findings', ['asset_id'], unique=False)
    op.create_index('ix_vm_findings_estate_plugin', 'vm_findings', ['estate_id', 'plugin_id'], unique=False)
    op.create_index('ix_vm_findings_upload', 'vm_findings', ['upload_id'], unique=False)
    op.create_table('vm_inventory_items',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('source_id', sa.String(), nullable=False),
    sa.Column('item_type', sa.String(length=20), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=True),
    sa.Column('short_key', sa.String(length=255), nullable=True),
    sa.Column('ip', sa.String(length=64), nullable=True),
    sa.Column('instance_id', sa.String(length=64), nullable=True),
    sa.Column('data', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['source_id'], ['vm_inventory_sources.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_inventory_items_source', 'vm_inventory_items', ['source_id'], unique=False)
    op.create_index('ix_vm_inventory_items_tenant_instance', 'vm_inventory_items', ['tenant_id', 'instance_id'], unique=False)
    op.create_index('ix_vm_inventory_items_tenant_ip', 'vm_inventory_items', ['tenant_id', 'ip'], unique=False)
    op.create_index('ix_vm_inventory_items_tenant_key', 'vm_inventory_items', ['tenant_id', 'short_key'], unique=False)
    op.create_table('vm_risk_links',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('host_type', sa.String(length=1), nullable=False),
    sa.Column('plugin_id', sa.String(length=16), nullable=False),
    sa.Column('risk_id', sa.String(), nullable=True),
    sa.Column('reason', sa.Text(), nullable=True),
    sa.Column('approved_by', sa.String(length=255), nullable=True),
    sa.Column('accepted_on', sa.Date(), nullable=True),
    sa.Column('review_by', sa.Date(), nullable=True),
    sa.Column('alt_control', sa.Text(), nullable=True),
    sa.Column('ref', sa.String(length=255), nullable=True),
    sa.Column('hosts', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('created_by', sa.String(), nullable=True),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['risk_id'], ['vm_risks.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('estate_id', 'host_type', 'plugin_id', name='uq_vm_risk_links')
    )
    op.create_table('vm_scan_health_devices',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('estate_id', sa.String(), nullable=False),
    sa.Column('upload_id', sa.String(), nullable=False),
    sa.Column('tenable_asset_id', sa.String(length=64), nullable=False),
    sa.Column('host', sa.String(length=255), nullable=False),
    sa.Column('short_key', sa.String(length=255), nullable=False),
    sa.Column('ipv4', sa.String(length=64), nullable=True),
    sa.Column('fqdn', sa.String(length=255), nullable=True),
    sa.Column('host_type', sa.String(length=1), nullable=False),
    sa.Column('os', sa.String(length=255), nullable=True),
    sa.Column('last_auth', sa.Date(), nullable=True),
    sa.Column('last_cred_seen', sa.Date(), nullable=True),
    sa.Column('status', sa.String(length=20), nullable=False),
    sa.Column('reasons', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
    sa.Column('plugins', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['estate_id'], ['client_estates.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['upload_id'], ['vm_uploads.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_scan_health_upload', 'vm_scan_health_devices', ['upload_id'], unique=False)
    op.create_table('vm_tracker_comments',
    sa.Column('tenant_id', sa.String(), nullable=False),
    sa.Column('entry_id', sa.String(), nullable=False),
    sa.Column('author_id', sa.String(), nullable=True),
    sa.Column('text', sa.Text(), nullable=False),
    sa.Column('id', sa.String(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['author_id'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['entry_id'], ['vuln_tracker.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_vm_tracker_comments_entry', 'vm_tracker_comments', ['entry_id'], unique=False)
    op.add_column('tenants', sa.Column('features', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False))
    op.add_column('vuln_tracker', sa.Column('estate_id', sa.String(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('host_type', sa.String(length=1), nullable=True))
    op.add_column('vuln_tracker', sa.Column('severity', sa.String(length=10), nullable=True))
    op.add_column('vuln_tracker', sa.Column('ticket_ref', sa.String(length=120), nullable=True))
    op.add_column('vuln_tracker', sa.Column('change_ref', sa.String(length=120), nullable=True))
    op.add_column('vuln_tracker', sa.Column('patching', sa.String(length=120), nullable=True))
    op.add_column('vuln_tracker', sa.Column('it_team_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('vuln_tracker', sa.Column('it_team_by', sa.String(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('it_team_note', sa.Text(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('dev_start', sa.Integer(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('last_open', sa.Integer(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('start_upload_id', sa.String(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('checked_upload_id', sa.String(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('vuln_tracker', sa.Column('device_keys', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False))
    op.add_column('vuln_tracker', sa.Column('mostly_fixed', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('vuln_tracker', sa.Column('created_by', sa.String(), nullable=True))
    op.add_column('vuln_tracker', sa.Column('updated_by', sa.String(), nullable=True))
    op.create_index(op.f('ix_vuln_tracker_estate_id'), 'vuln_tracker', ['estate_id'], unique=False)
    op.create_foreign_key('vuln_tracker_created_by_fkey', 'vuln_tracker', 'users', ['created_by'], ['id'], ondelete='SET NULL')
    op.create_foreign_key('vuln_tracker_updated_by_fkey', 'vuln_tracker', 'users', ['updated_by'], ['id'], ondelete='SET NULL')
    op.create_foreign_key('vuln_tracker_it_team_by_fkey', 'vuln_tracker', 'users', ['it_team_by'], ['id'], ondelete='SET NULL')
    op.create_foreign_key('vuln_tracker_estate_id_fkey', 'vuln_tracker', 'client_estates', ['estate_id'], ['id'], ondelete='SET NULL')
    #


def downgrade() -> None:
#
    # WARNING: constraint name is None; this directive will fail as
    # rendered.  Add a name, or use a naming convention; see
    # https://alembic.sqlalchemy.org/en/latest/naming.html
    op.drop_constraint('vuln_tracker_estate_id_fkey', 'vuln_tracker', type_='foreignkey')
    # WARNING: constraint name is None; this directive will fail as
    # rendered.  Add a name, or use a naming convention; see
    # https://alembic.sqlalchemy.org/en/latest/naming.html
    op.drop_constraint('vuln_tracker_it_team_by_fkey', 'vuln_tracker', type_='foreignkey')
    # WARNING: constraint name is None; this directive will fail as
    # rendered.  Add a name, or use a naming convention; see
    # https://alembic.sqlalchemy.org/en/latest/naming.html
    op.drop_constraint('vuln_tracker_updated_by_fkey', 'vuln_tracker', type_='foreignkey')
    # WARNING: constraint name is None; this directive will fail as
    # rendered.  Add a name, or use a naming convention; see
    # https://alembic.sqlalchemy.org/en/latest/naming.html
    op.drop_constraint('vuln_tracker_created_by_fkey', 'vuln_tracker', type_='foreignkey')
    op.drop_index(op.f('ix_vuln_tracker_estate_id'), table_name='vuln_tracker')
    op.drop_column('vuln_tracker', 'updated_by')
    op.drop_column('vuln_tracker', 'created_by')
    op.drop_column('vuln_tracker', 'mostly_fixed')
    op.drop_column('vuln_tracker', 'device_keys')
    op.drop_column('vuln_tracker', 'resolved_at')
    op.drop_column('vuln_tracker', 'checked_upload_id')
    op.drop_column('vuln_tracker', 'start_upload_id')
    op.drop_column('vuln_tracker', 'last_open')
    op.drop_column('vuln_tracker', 'dev_start')
    op.drop_column('vuln_tracker', 'it_team_note')
    op.drop_column('vuln_tracker', 'it_team_by')
    op.drop_column('vuln_tracker', 'it_team_at')
    op.drop_column('vuln_tracker', 'patching')
    op.drop_column('vuln_tracker', 'change_ref')
    op.drop_column('vuln_tracker', 'ticket_ref')
    op.drop_column('vuln_tracker', 'severity')
    op.drop_column('vuln_tracker', 'host_type')
    op.drop_column('vuln_tracker', 'estate_id')
    op.drop_column('tenants', 'features')
    op.drop_index('ix_vm_tracker_comments_entry', table_name='vm_tracker_comments')
    op.drop_table('vm_tracker_comments')
    op.drop_index('ix_vm_scan_health_upload', table_name='vm_scan_health_devices')
    op.drop_table('vm_scan_health_devices')
    op.drop_table('vm_risk_links')
    op.drop_index('ix_vm_inventory_items_tenant_key', table_name='vm_inventory_items')
    op.drop_index('ix_vm_inventory_items_tenant_ip', table_name='vm_inventory_items')
    op.drop_index('ix_vm_inventory_items_tenant_instance', table_name='vm_inventory_items')
    op.drop_index('ix_vm_inventory_items_source', table_name='vm_inventory_items')
    op.drop_table('vm_inventory_items')
    op.drop_index('ix_vm_findings_upload', table_name='vm_findings')
    op.drop_index('ix_vm_findings_estate_plugin', table_name='vm_findings')
    op.drop_index('ix_vm_findings_asset', table_name='vm_findings')
    op.drop_table('vm_findings')
    op.drop_index('uq_vm_uploads_current', table_name='vm_uploads', postgresql_where=sa.text('is_current'))
    op.drop_index('ix_vm_uploads_tenant_estate_kind', table_name='vm_uploads')
    op.drop_table('vm_uploads')
    op.drop_index('ix_vm_upload_batches_tenant_id', table_name='vm_upload_batches')
    op.drop_table('vm_upload_batches')
    op.drop_table('vm_server_notes')
    op.drop_table('vm_risks')
    op.drop_index('ix_vm_inventory_sources_tenant_kind', table_name='vm_inventory_sources')
    op.drop_table('vm_inventory_sources')
    op.drop_table('vm_estate_rules')
    op.drop_index('ix_vm_device_exclusions_estate_kind', table_name='vm_device_exclusions')
    op.drop_table('vm_device_exclusions')
    op.drop_index('ix_vm_change_log_entity', table_name='vm_change_log')
    op.drop_table('vm_change_log')
    op.drop_index('ix_vm_assets_tenant_short_key', table_name='vm_assets')
    op.drop_index('ix_vm_assets_tenant_ipv4', table_name='vm_assets')
    op.drop_table('vm_assets')
    op.drop_index('ix_user_estate_access_user_id', table_name='user_estate_access')
    op.drop_table('user_estate_access')
    op.drop_table('vm_plugins')
    op.drop_index('ix_client_estates_tenant_id', table_name='client_estates')
    op.drop_table('client_estates')
    #
