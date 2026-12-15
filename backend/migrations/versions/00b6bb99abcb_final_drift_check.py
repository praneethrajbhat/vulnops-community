"""final_drift_check  (REPAIRED in P0 batch 2, 2026-11-03: now a no-op)

Revision ID: 00b6bb99abcb
Revises: a9b9413faa68
Create Date: 2026-05-24 14:40:34.309505

Production applied this revision with `alembic stamp` only (AI_CONTEXT.md,
"Alembic migration chain (Phase 28 onwards)").
Its original autogenerate body (dropping idx_attack_chains_tenant, uq_custom_patterns_tenant_slug,
ix_user_audit_logs_created_at and vulnerability_findings.mitre_mapping) described
model drift, not intended changes, and was never executed. Production still has
all of those objects.

The body is now an explicit no-op in both directions, which matches what
production actually experienced. Production is past this revision and never
runs it again. Original body: migrations/_archive/stamped_original_bodies/.
"""

# revision identifiers, used by Alembic.
revision = '00b6bb99abcb'
down_revision = 'a9b9413faa68'
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
