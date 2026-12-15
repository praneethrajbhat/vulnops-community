"""Add persistent provider jobs, cursor and optional scheduling.

Revision ID: ec94ba120d35
Revises: eb23f7c8142a
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "ec94ba120d35"
down_revision = "eb23f7c8142a"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("vm_connections", sa.Column("sync_cursor", JSONB(), nullable=True))
    op.add_column("vm_connections", sa.Column("schedule_minutes", sa.Integer(), nullable=True))
    op.add_column("vm_connections", sa.Column("schedule_actor", sa.String(), nullable=True))
    op.add_column("vm_connections", sa.Column("next_sync_at", sa.DateTime(timezone=True), nullable=True))
    op.create_foreign_key("fk_vm_connections_schedule_actor", "vm_connections", "users",
                          ["schedule_actor"], ["id"], ondelete="SET NULL")
    op.create_table(
        "vm_integration_jobs",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("tenant_id", sa.String(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("estate_id", sa.String(), sa.ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False),
        sa.Column("connection_id", sa.String(), sa.ForeignKey("vm_connections.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_id", sa.String(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("idempotency_key", sa.String(36), nullable=False),
        sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("progress", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("result", JSONB(), nullable=True),
        sa.Column("error", sa.String(100), nullable=True),
        sa.Column("run_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("connection_id", "idempotency_key", name="uq_vm_job_idempotency"),
    )
    op.create_index("uq_vm_job_active", "vm_integration_jobs", ["connection_id"], unique=True,
                    postgresql_where=sa.text("status::text = ANY (ARRAY['queued'::text, 'running'::text])"))
    op.create_index("ix_vm_job_tenant_connection", "vm_integration_jobs", ["tenant_id", "connection_id", "created_at"])


def downgrade():
    op.drop_table("vm_integration_jobs")
    op.drop_constraint("fk_vm_connections_schedule_actor", "vm_connections", type_="foreignkey")
    for name in ("next_sync_at", "schedule_actor", "schedule_minutes", "sync_cursor"):
        op.drop_column("vm_connections", name)
