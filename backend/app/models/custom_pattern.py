"""
"""
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import UniqueConstraint, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.models.base import Base


class CustomPattern(Base):
    __tablename__ = "custom_patterns"
    __table_args__ = (UniqueConstraint("tenant_id", "slug", name="uq_custom_patterns_tenant_slug"),)

    id: Mapped[str] = mapped_column(String(), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(
        String(), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text(), nullable=True)
    prompt_instructions: Mapped[str] = mapped_column(Text(), nullable=False)
    created_by: Mapped[Optional[str]] = mapped_column(
        String(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    def __repr__(self):
        return f"<CustomPattern id={self.id!r} slug={self.slug!r}>"
