"""
VulnOps — License Model (On-Prem Only)
Stores the validated cryptographic RSA-signed license key for on-prem deployments.
In SaaS mode this table exists but is never used.
"""
from typing import Optional
from datetime import datetime
from sqlalchemy import String, DateTime, Boolean, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class License(Base):
    __tablename__ = "licenses"

    # The original signed license key string (base64-encoded JSON + RSA signature)
    raw_license_key: Mapped[str] = mapped_column(Text, nullable=False)

    # Decoded fields from the license payload
    licensee_name: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    licensee_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    license_type: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)  # e.g. "onprem_standard"
    issued_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Features enabled by this license (JSON array as text)
    features: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    is_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    validation_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:
        return f"<License id={self.id!r} licensee={self.licensee_name!r} valid={self.is_valid!r}>"
