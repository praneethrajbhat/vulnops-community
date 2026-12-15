"""should_be_empty  (REPAIRED in P0 batch 2, 2026-11-03: now a no-op)

Revision ID: 45b9db842b5c
Revises: 00b6bb99abcb
Create Date: 2026-05-24 14:41:49.203785

Production applied this revision with `alembic stamp` only (AI_CONTEXT.md,
"Alembic migration chain (Phase 28 onwards)").
Its original autogenerate body (renaming idx_attack_chains_tenant to
ix_attack_chains_tenant_id) described model drift and was never executed.
Production's index is still named idx_attack_chains_tenant (see models/attack_chain.py).

The body is now an explicit no-op in both directions, which matches what
production actually experienced. Production is past this revision and never
runs it again. Original body: migrations/_archive/stamped_original_bodies/.
"""

# revision identifiers, used by Alembic.
revision = '45b9db842b5c'
down_revision = '00b6bb99abcb'
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
