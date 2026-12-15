"""convert remediation pattern to varchar

Revision ID: be9e0d020814
Revises: b86c8642a149
Create Date: 2026-05-15
"""
from alembic import op
import sqlalchemy as sa

revision = "be9e0d020814"
down_revision = "b86c8642a149"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Step 1: Add a new varchar column
    op.add_column(
        "vulnerability_findings",
        sa.Column("remediation_pattern_new", sa.String(120), nullable=True),
    )

    # Step 2: Copy existing enum values (uppercase) to new column as lowercase strings
    op.execute("""
        UPDATE vulnerability_findings
        SET remediation_pattern_new = LOWER(remediation_pattern::text)
        WHERE remediation_pattern IS NOT NULL
    """)

    # Step 3: Drop the old enum column
    op.drop_column("vulnerability_findings", "remediation_pattern")

    # Step 4: Rename new column to remediation_pattern
    op.alter_column(
        "vulnerability_findings",
        "remediation_pattern_new",
        new_column_name="remediation_pattern",
    )

    # Step 5: Recreate index
    op.create_index(
        "ix_vulnerability_findings_remediation_pattern",
        "vulnerability_findings",
        ["remediation_pattern"],
    )

    # Step 6: Drop the enum type
    op.execute("DROP TYPE IF EXISTS remediationpattern")


def downgrade() -> None:
    # Not trivially reversible — would need to recreate enum and cast back
    raise NotImplementedError("Downgrade not supported for this migration")
