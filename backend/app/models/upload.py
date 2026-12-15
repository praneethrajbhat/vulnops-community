"""
VulnOps — Scan Upload Model
Tracks each CSV file uploaded by a tenant.
"""
from typing import Optional
from datetime import datetime
from sqlalchemy import String, ForeignKey, Integer, Enum as SAEnum, Text, DateTime
from sqlalchemy.orm import Mapped, mapped_column, relationship
import enum

from app.models.base import Base


class UploadStatus(str, enum.Enum):
    PENDING = "pending"
    PARSING = "parsing"
    PARSED = "parsed"
    GENERATING = "generating"
    COMPLETED = "completed"
    FAILED = "failed"


class ScanUpload(Base):
    __tablename__ = "scan_uploads"
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    file_purged_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant: Mapped["Tenant"] = relationship("Tenant", back_populates="uploads")

    original_filename: Mapped[str] = mapped_column(String(500), nullable=False)

    # Storage path on the server (relative to upload dir)
    storage_path: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)

    row_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    parsed_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    error_count: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    status: Mapped[UploadStatus] = mapped_column(
        SAEnum(UploadStatus, name="upload_status"),
        default=UploadStatus.PENDING,
        nullable=False,
        index=True,
    )

    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    uploaded_by: Mapped[Optional[str]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    # Relationships
    findings: Mapped[list["VulnerabilityFinding"]] = relationship(
        "VulnerabilityFinding", back_populates="scan_upload", cascade="all, delete-orphan"
    )
    def __repr__(self) -> str:
        return f"<ScanUpload id={self.id!r} status={self.status!r} file={self.original_filename!r}>"
