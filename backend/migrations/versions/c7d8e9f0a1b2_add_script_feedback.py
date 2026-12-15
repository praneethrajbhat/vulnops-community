"""add script_feedback table

Revision ID: c7d8e9f0a1b2
Revises: be9e0d020814
Create Date: 2026-05-20

NOTE: Run `alembic current` on the server and replace down_revision below.
This is a manual migration — do NOT run autogenerate, it will try to drop tables.
"""
from alembic import op
import sqlalchemy as sa


revision = "c7d8e9f0a1b2"
down_revision = "be9e0d020814"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "script_feedback",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column(
            "script_id",
            sa.String(),
            sa.ForeignKey("generated_scripts.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("feedback_text", sa.Text(), nullable=False),
        sa.Column(
            "submitted_by",
            sa.String(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("generation_attempt", sa.Integer(), nullable=False, default=1),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )


def downgrade() -> None:
    op.drop_table("script_feedback")
