"""verify_clean_drift

Revision ID: a9b9413faa68
Revises: 34cd5cc9b3fb
Create Date: 2026-05-24 14:39:04.328159
"""
from alembic import op
import sqlalchemy as sa

revision = 'a9b9413faa68'
down_revision = '34cd5cc9b3fb'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Add missing indexes only — all other detected changes are model drift, not real DB changes
    op.create_index('ix_generated_scripts_deleted_at', 'generated_scripts', ['deleted_at'], unique=False)
    op.create_index('ix_scan_uploads_deleted_at', 'scan_uploads', ['deleted_at'], unique=False)
    op.create_index('ix_script_feedback_finding_id', 'script_feedback', ['finding_id'], unique=False)
    op.create_index('ix_vulnerability_findings_deleted_at', 'vulnerability_findings', ['deleted_at'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_vulnerability_findings_deleted_at', table_name='vulnerability_findings')
    op.drop_index('ix_script_feedback_finding_id', table_name='script_feedback')
    op.drop_index('ix_scan_uploads_deleted_at', table_name='scan_uploads')
    op.drop_index('ix_generated_scripts_deleted_at', table_name='generated_scripts')
