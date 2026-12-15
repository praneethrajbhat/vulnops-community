"""add_totp_2fa_columns  (REPAIRED in P0 batch 2, 2026-11-03)

Revision ID: 34cd5cc9b3fb
Revises: c7d8e9f0a1b2
Create Date: 2026-05-24 14:24:04.042806

WHY THIS FILE WAS CHANGED
-------------------------
Production never executed this revision: it was applied with `alembic stamp`
after the TOTP columns had been added by direct SQL (AI_CONTEXT.md, "Alembic
migration chain (Phase 28 onwards)"). The original body was stale
autogenerate output produced while the models lagged the real database; it
DROPPED attack_chains, intel_findings.mitre_mapping and
vulnerability_findings.mitre_mapping, which production still has and uses.
On an empty database it failed at its first statement. The original body is
preserved in migrations/_archive/stamped_original_bodies/.

WHAT THIS REVISION NOW DOES
---------------------------
It reconstructs every schema object that production acquired outside Alembic
before 2026-05-24, so that a fresh install reaches the same schema as the
production database at this revision. Production (already past this revision,
at head 906b2c0d1003) never runs it again, so this change cannot alter the
production database.

Evidence level per object (verify against the restored schema dump, Batch 2
evidence request):
  E1  reflected from the real DB by this revision's original autogenerate
      downgrade() body (strongest available evidence)
  E2  DDL from the stray, never-registered migration file in
      backend/alembic/versions/ (now archived)
  E3  SQLAlchemy model + the constraint that NOT NULL columns added to
      populated tables needed a server default
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = '34cd5cc9b3fb'
down_revision = 'c7d8e9f0a1b2'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── tenants (E3: Phase 10 direct SQL) ────────────────────────────────
    op.add_column('tenants', sa.Column('csv_retention_days', sa.Integer(), nullable=False,
                                       server_default=sa.text('30')))

    # ── users: TOTP 2FA (E3: Phase 28 direct SQL) ────────────────────────
    op.add_column('users', sa.Column('totp_secret', sa.String(length=64), nullable=True))
    op.add_column('users', sa.Column('totp_enabled', sa.Boolean(), nullable=False,
                                     server_default=sa.text('false')))
    op.add_column('users', sa.Column('totp_required', sa.Boolean(), nullable=False,
                                     server_default=sa.text('false')))
    op.add_column('users', sa.Column('totp_verified_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('users', sa.Column('remember_device_token', sa.String(length=128), nullable=True))
    op.add_column('users', sa.Column('remember_device_until', sa.DateTime(timezone=True), nullable=True))

    # ── soft delete / retention (E3: Phase 10/16 direct SQL) ─────────────
    # Indexes on deleted_at are created by the next revision (a9b9413faa68),
    # which production did execute.
    op.add_column('scan_uploads', sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('scan_uploads', sa.Column('file_purged_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('vulnerability_findings', sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('generated_scripts', sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True))

    # ── vulnerability_findings enrichment (E2 os_name/age_of_vuln; E1 mitre_mapping)
    op.add_column('vulnerability_findings', sa.Column('os_name', sa.String(length=256), nullable=True))
    op.add_column('vulnerability_findings', sa.Column('age_of_vuln', sa.String(length=64), nullable=True))
    op.add_column('vulnerability_findings', sa.Column('mitre_mapping',
                                                      postgresql.JSONB(astext_type=sa.Text()), nullable=True))

    # ── script_feedback changes (E1 script_id/updated_at/FK; E3 finding_id) ─
    op.add_column('script_feedback', sa.Column('finding_id', sa.String(), nullable=True))
    op.create_foreign_key('script_feedback_finding_id_fkey', 'script_feedback', 'vulnerability_findings',
                          ['finding_id'], ['id'], ondelete='CASCADE')
    op.add_column('script_feedback', sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True,
                                               server_default=sa.text('now()')))
    op.alter_column('script_feedback', 'script_id', existing_type=sa.String(), nullable=True)
    op.drop_constraint('script_feedback_script_id_fkey', 'script_feedback', type_='foreignkey')
    op.create_foreign_key('script_feedback_script_id_fkey', 'script_feedback', 'generated_scripts',
                          ['script_id'], ['id'], ondelete='SET NULL')

    # ── attack_chains (E1: Phase 10 direct SQL) ──────────────────────────
    op.create_table(
        'attack_chains',
        sa.Column('id', sa.String(), server_default=sa.text('(gen_random_uuid())::character varying'),
                  nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('chain_data', postgresql.JSONB(astext_type=sa.Text()),
                  server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column('status', sa.String(length=20), server_default=sa.text("'PENDING'::character varying"),
                  nullable=False),
        sa.Column('generated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('next_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='attack_chains_tenant_id_fkey',
                                ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name='attack_chains_pkey'),
    )
    op.create_index('idx_attack_chains_tenant', 'attack_chains', ['tenant_id'], unique=False)

    # ── tracker (E2: Phase 21 direct SQL, DDL from the stray migration) ──
    op.create_table(
        'tracker_tenants',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='tracker_tenants_tenant_id_fkey',
                                ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name='tracker_tenants_pkey'),
    )
    op.create_index('ix_tracker_tenants_tenant_id', 'tracker_tenants', ['tenant_id'], unique=False)
    op.create_table(
        'vuln_tracker',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('tenant_id', sa.String(), nullable=False),
        sa.Column('tracker_tenant_id', sa.String(), nullable=True),
        sa.Column('plugin_id', sa.String(length=32), nullable=True),
        sa.Column('plugin_name', sa.String(length=512), nullable=False),
        sa.Column('solution', sa.Text(), nullable=True),
        sa.Column('count', sa.Integer(), server_default=sa.text('0'), nullable=True),
        sa.Column('assigned_to', sa.String(length=255), nullable=True),
        sa.Column('engineer_comment', sa.Text(), nullable=True),
        sa.Column('status', sa.String(length=60), server_default=sa.text("'Open'::character varying"),
                  nullable=False),
        sa.Column('blocker_comment', sa.Text(), nullable=True),
        sa.Column('risk_register', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('alternative_control', sa.Text(), nullable=True),
        sa.Column('date_identified', sa.Date(), nullable=True),
        sa.Column('target_fix_date', sa.Date(), nullable=True),
        sa.Column('date_resolved', sa.Date(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name='vuln_tracker_tenant_id_fkey',
                                ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tracker_tenant_id'], ['tracker_tenants.id'],
                                name='vuln_tracker_tracker_tenant_id_fkey', ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id', name='vuln_tracker_pkey'),
    )
    op.create_index('ix_vuln_tracker_tenant_id', 'vuln_tracker', ['tenant_id'], unique=False)
    op.create_index('ix_vuln_tracker_tracker_tenant_id', 'vuln_tracker', ['tracker_tenant_id'], unique=False)
    op.create_index('ix_vuln_tracker_plugin_id', 'vuln_tracker', ['plugin_id'], unique=False)
    op.create_index('ix_vuln_tracker_status', 'vuln_tracker', ['status'], unique=False)


def downgrade() -> None:
    # WARNING: never run against production. Production is at 906b2c0d1003;
    # downgrading below this revision would drop live tables and columns.
    op.drop_index('ix_vuln_tracker_status', table_name='vuln_tracker')
    op.drop_index('ix_vuln_tracker_plugin_id', table_name='vuln_tracker')
    op.drop_index('ix_vuln_tracker_tracker_tenant_id', table_name='vuln_tracker')
    op.drop_index('ix_vuln_tracker_tenant_id', table_name='vuln_tracker')
    op.drop_table('vuln_tracker')
    op.drop_index('ix_tracker_tenants_tenant_id', table_name='tracker_tenants')
    op.drop_table('tracker_tenants')
    op.drop_index('idx_attack_chains_tenant', table_name='attack_chains')
    op.drop_table('attack_chains')

    op.drop_constraint('script_feedback_script_id_fkey', 'script_feedback', type_='foreignkey')
    op.create_foreign_key('script_feedback_script_id_fkey', 'script_feedback', 'generated_scripts',
                          ['script_id'], ['id'], ondelete='CASCADE')
    op.alter_column('script_feedback', 'script_id', existing_type=sa.String(), nullable=False)
    op.drop_column('script_feedback', 'updated_at')
    op.drop_constraint('script_feedback_finding_id_fkey', 'script_feedback', type_='foreignkey')
    op.drop_column('script_feedback', 'finding_id')

    op.drop_column('vulnerability_findings', 'mitre_mapping')
    op.drop_column('vulnerability_findings', 'age_of_vuln')
    op.drop_column('vulnerability_findings', 'os_name')
    op.drop_column('generated_scripts', 'deleted_at')
    op.drop_column('vulnerability_findings', 'deleted_at')
    op.drop_column('scan_uploads', 'file_purged_at')
    op.drop_column('scan_uploads', 'deleted_at')

    op.drop_column('users', 'remember_device_until')
    op.drop_column('users', 'remember_device_token')
    op.drop_column('users', 'totp_verified_at')
    op.drop_column('users', 'totp_required')
    op.drop_column('users', 'totp_enabled')
    op.drop_column('users', 'totp_secret')

    op.drop_column('tenants', 'csv_retention_days')
