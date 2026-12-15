"""
intel_finding.py — Intel Finding Model

Stores vulnerability intel pushed from ThreatIntel via the internal pipeline.
Each row represents one approved ThreatIntel article that contains actionable CVE data.

Workflow: pending_review → (admin reviews) → scripts_generated | engineering_context | dismissed

This is the VulnOps side of the ThreatIntel → VulnOps pipeline.
ThreatIntel pushes articles here via POST /api/intel/ingest.
"""

import enum
from typing import Optional

from sqlalchemy import Text as _Text, String, Float, Text, Boolean, DateTime, ForeignKey
from sqlalchemy.dialects.postgresql import JSONB as _JSONB
from sqlalchemy import Text as _Text, Enum as SAEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class IntelStatus(str, enum.Enum):
    """Workflow states for an intel finding."""
    PENDING_REVIEW = "pending_review"          # Just arrived from ThreatIntel, waiting for admin
    IN_PROGRESS = "in_progress"                # Admin is actively editing/reviewing
    SCRIPTS_GENERATED = "scripts_generated"    # Claude generated detection/remediation/rollback
    ENGINEERING_CONTEXT = "engineering_context" # Claude generated analysis (not scriptable)
    DISMISSED = "dismissed"                    # Admin decided this is not actionable


class IntelFinding(Base):
    """
    One intel finding = one ThreatIntel article that passed the filter criteria:
    - category is 'vulnerability' or 'advisory'
    - has at least one CVE ID
    - risk_score >= 4.0

    The admin reviews, edits fields, then triggers script generation or dismisses.
    """
    __tablename__ = "intel_findings"

    # --- Tenant isolation (matches all other VulnOps tables) ---
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # --- Source reference (links back to ThreatIntel) ---
    # UNIQUE constraint prevents the same article from being ingested twice
    threatintel_article_id: Mapped[str] = mapped_column(
        String(100), nullable=False, unique=True, index=True,
    )
    source_url: Mapped[Optional[str]] = mapped_column(String(2000), nullable=True)
    source_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    # --- CVE data ---
    # Stored as JSON array string: '["CVE-2026-12345", "CVE-2026-12346"]'
    cve_ids: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cvss3_base_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    risk_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    # --- ThreatIntel content (read-only reference, not editable by admin) ---
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ti_content: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # --- Crawled data (auto-extracted from source_url by intel_crawler) ---
    # JSON blob: {"affected_versions": "...", "fixed_version": "...", "install_paths": [...]}
    crawled_data: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # --- Admin-editable fields (human fills/corrects before script generation) ---
    solution: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    affected_software: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    affected_versions: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    fixed_version: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    install_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    # One of the 8 remediation patterns, or NULL if admin hasn't classified yet
    remediation_pattern: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)

    # --- Workflow state ---
    status: Mapped[IntelStatus] = mapped_column(
        SAEnum(IntelStatus, name="intel_status"),
        default=IntelStatus.PENDING_REVIEW,
        nullable=False,
    )
    # Admin toggle: can Claude generate full scripts, or just engineering context?
    is_scriptable: Mapped[bool] = mapped_column(Boolean, default=True)
    # Claude's analysis when is_scriptable=False
    engineering_context: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Rich text notes from admin (same Tiptap pattern as vulnerability findings)
    deployment_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # --- When ThreatIntel published the original article ---
    published_at: Mapped[Optional[str]] = mapped_column(
        DateTime(timezone=True), nullable=True,
    )

    # --- MITRE ATT&CK mapping (Phase 10, added via direct SQL) ---
    mitre_mapping: Mapped[Optional[dict]] = mapped_column(_JSONB, nullable=True)

    # --- Relationship: scripts generated from this intel finding ---
    scripts: Mapped[list["GeneratedScript"]] = relationship(
        "GeneratedScript",
        back_populates="intel_finding",
        foreign_keys="GeneratedScript.intel_finding_id",
    )

    def __repr__(self) -> str:
        return f"<IntelFinding id={self.id!r} title={self.title!r} status={self.status!r}>"
