"""tracker assignment + user permissions (P0 batch 3a)

Revision ID: c0f3a7b1e201
Revises: 906b2c0d1003
Create Date: 2026-11-03

Adds:
  users.permissions          JSONB NOT NULL DEFAULT '[]'   explicit grants
                             (e.g. "tracker.read_all"); see app/services/authz.py
  vuln_tracker.assigned_user_id  FK users.id ON DELETE SET NULL (+ index)

Backfill: assigned_user_id is set only where vuln_tracker.assigned_to matches
exactly one user (case-insensitive full_name or email) in the entry's tenant,
or a tenant-less user (single-tenant / on-prem installs). Ambiguous or
unmatched rows stay NULL (admin-only until reassigned). assigned_to text is
left unchanged.

Production note (2026-11-03, read-only check): 3 tracker rows, all 3 match
exactly one user under this rule.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = 'c0f3a7b1e201'
down_revision = '906b2c0d1003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('permissions', postgresql.JSONB(astext_type=sa.Text()),
                                     nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column('vuln_tracker', sa.Column('assigned_user_id', sa.String(), nullable=True))
    op.create_foreign_key('vuln_tracker_assigned_user_id_fkey', 'vuln_tracker', 'users',
                          ['assigned_user_id'], ['id'], ondelete='SET NULL')
    op.create_index('ix_vuln_tracker_assigned_user_id', 'vuln_tracker', ['assigned_user_id'],
                    unique=False)
    op.execute("""
        UPDATE vuln_tracker t
        SET assigned_user_id = m.user_id
        FROM (
            SELECT t2.id AS tracker_id, min(u.id) AS user_id
            FROM vuln_tracker t2
            JOIN users u
              ON (u.tenant_id = t2.tenant_id OR u.tenant_id IS NULL)
             AND (lower(btrim(u.full_name)) = lower(btrim(t2.assigned_to))
                  OR lower(u.email) = lower(btrim(t2.assigned_to)))
            WHERE coalesce(btrim(t2.assigned_to), '') <> ''
            GROUP BY t2.id
            HAVING count(DISTINCT u.id) = 1
        ) m
        WHERE t.id = m.tracker_id
    """)


def downgrade() -> None:
    op.drop_index('ix_vuln_tracker_assigned_user_id', table_name='vuln_tracker')
    op.drop_constraint('vuln_tracker_assigned_user_id_fkey', 'vuln_tracker', type_='foreignkey')
    op.drop_column('vuln_tracker', 'assigned_user_id')
    op.drop_column('users', 'permissions')
