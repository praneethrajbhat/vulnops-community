"""VulnOps — Attack Chain model"""
from sqlalchemy import Column, String, DateTime, ForeignKey, Index
from sqlalchemy.dialects.postgresql import JSONB
from app.models.base import Base
from datetime import datetime, timezone


class AttackChain(Base):
    __tablename__ = "attack_chains"
    __table_args__ = (
        Index("idx_attack_chains_tenant", "tenant_id"),
    )

    id = Column(String, primary_key=True)
    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    chain_data = Column(JSONB, nullable=False, default={})
    status = Column(String(20), nullable=False, default="PENDING")
    generated_at = Column(DateTime(timezone=True))
    next_run_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))
