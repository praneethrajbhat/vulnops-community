"""Durable platform audit of organisation / client-estate administration
(archive, restore, permanent deletion). No foreign keys: a record outlives the
organisation, estates and users it describes. It keeps only identifiers, names,
codes and record counts (a tombstone), never the deleted data itself."""
from typing import Optional

from sqlalchemy import Index, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AdminAuditLog(Base):
    __tablename__ = "admin_audit_log"
    __table_args__ = (Index("ix_admin_audit_log_created_at", "created_at"),)

    actor_id: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    actor_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(40), nullable=False)       # archive | restore | delete | delete_refused
    outcome: Mapped[str] = mapped_column(String(20), nullable=False)      # ok | refused | failed
    targets: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)   # {tenants:[{id,name}], estates:[{id,code,name,tenant_id}]}
    counts: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)    # per category / table
    detail: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)    # backup, file cleanup, reason
