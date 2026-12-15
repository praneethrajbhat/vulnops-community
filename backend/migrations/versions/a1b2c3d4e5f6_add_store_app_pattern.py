"""add store_app to remediationpattern enum

Revision ID: a1b2c3d4e5f6
Revises: f9d6d9d41911
Create Date: 2026-04-24 13:00:00.000000
"""
from alembic import op
import sqlalchemy as sa

revision = 'a1b2c3d4e5f6'
down_revision = 'f9d6d9d41911'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # PostgreSQL requires ALTER TYPE to add enum values.
    # Cannot use IF NOT EXISTS on older PG versions — safe to run idempotently
    # because Alembic tracks whether this migration has run.
    op.execute("ALTER TYPE remediationpattern ADD VALUE IF NOT EXISTS 'STORE_APP'")


def downgrade() -> None:
    # PostgreSQL does not support removing enum values.
    # To roll back: drop and recreate the enum without STORE_APP.
    # This is destructive — only run if no STORE_APP rows exist.
    op.execute("""
        ALTER TABLE vulnerability_findings
            ALTER COLUMN remediation_pattern
            TYPE VARCHAR(64);
    """)
    op.execute("DROP TYPE IF EXISTS remediationpattern")
    op.execute("""
        CREATE TYPE remediationpattern AS ENUM (
            'APP_UPGRADE', 'FULL_UNINSTALL', 'FILE_REMOVAL',
            'REGISTRY_HARDENING', 'SERVICE_VALIDATION',
            'PER_USER_INSTALL', 'UNKNOWN'
        )
    """)
    op.execute("""
        ALTER TABLE vulnerability_findings
            ALTER COLUMN remediation_pattern
            TYPE remediationpattern
            USING remediation_pattern::remediationpattern;
    """)
