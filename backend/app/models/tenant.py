"""
VulnOps — Tenant Model
SaaS: one row per client organisation.
On-prem: always exactly one row (the fixed ONPREM_TENANT_ID).
"""
from datetime import datetime
from typing import Optional, List
from sqlalchemy import String, Boolean,  Integer, DateTime
from sqlalchemy import text as sa_text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class Tenant(Base):
    __tablename__ = "tenants"
    csv_retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=30, server_default="30")
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Archived by a superadmin (reversible): its users cannot sign in; data kept.
    archived_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    archived_by: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    # Feature flags + Vulnerability Manager settings, e.g.
    # {"vm": true}
    features: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict,
                                           server_default=sa_text("'{}'::jsonb"))

    # Contact / billing
    contact_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # IP allowlist — comma-separated CIDRs/IPs (overrides global ALLOWED_IPS for this tenant)
    allowed_ips: Mapped[Optional[str]] = mapped_column(String(2000), nullable=True)

    # Relationships
    users: Mapped[List["User"]] = relationship(
        "User", back_populates="tenant", cascade="all, delete-orphan"
    )
    uploads: Mapped[List["ScanUpload"]] = relationship(
        "ScanUpload", back_populates="tenant", cascade="all, delete-orphan"
    )
    ai_keys: Mapped[List["AIKey"]] = relationship(
        "AIKey", back_populates="tenant", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Tenant id={self.id!r} slug={self.slug!r}>"
