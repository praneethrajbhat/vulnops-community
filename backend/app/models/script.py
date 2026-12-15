"""
VulnOps — Generated Script Model
Stores the AI-generated PowerShell scripts for each vulnerability.
One vulnerability can have 1-3 associated scripts (detection, remediation, rollback).

MODIFIED for ThreatIntel pipeline:
- vulnerability_id is now NULLABLE (was required)
- intel_finding_id added as nullable FK
- A script comes from CSV pipeline (vulnerability_id) OR intel pipeline (intel_finding_id)
- Application code enforces: exactly one of the two must be set, never both, never neither
"""

import enum
from typing import Optional
from datetime import datetime

from sqlalchemy import String, ForeignKey, Text, Enum as SAEnum, Column, DateTime
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class ScriptType(str, enum.Enum):
    DETECTION = "detection"
    REMEDIATION = "remediation"
    ROLLBACK = "rollback"


class ScriptStatus(str, enum.Enum):
    GENERATING = "generating"
    COMPLETED = "completed"
    FAILED = "failed"


class GeneratedScript(Base):
    __tablename__ = "generated_scripts"
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # --- CSV pipeline FK (existing) — NOW NULLABLE ---
    # Previously nullable=False. Made nullable so intel-pipeline scripts
    # can exist without a VulnerabilityFinding row.
    vulnerability_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("vulnerability_findings.id", ondelete="CASCADE"),
        nullable=True,   # CHANGED from False → True
        index=True,
    )

    # --- Intel pipeline FK (NEW) ---
    # Set when script was generated from a ThreatIntel finding.
    # NULL for scripts generated from the CSV/Tenable pipeline.
    intel_finding_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("intel_findings.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    script_type: Mapped[ScriptType] = mapped_column(
        SAEnum(ScriptType, name="script_type"),
        nullable=False,
    )
    status: Mapped[ScriptStatus] = mapped_column(
        SAEnum(ScriptStatus, name="script_status"),
        default=ScriptStatus.GENERATING,
        nullable=False,
    )
    # The generated PowerShell content
    content: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Which AI engine was used (e.g. "claude-3-7-sonnet", "ollama/gemma3")
    ai_engine_used: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    # Stage 1 context built by Ollama
    ollama_context: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Error message if generation failed
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Validator results
    validation_passed: Mapped[Optional[bool]] = mapped_column(nullable=True)
    validation_errors: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Token usage
    input_tokens: Mapped[Optional[int]] = mapped_column(nullable=True)
    output_tokens: Mapped[Optional[int]] = mapped_column(nullable=True)

    # --- Relationships ---
    # CSV pipeline relationship (existing)
    finding: Mapped[Optional["VulnerabilityFinding"]] = relationship(
        "VulnerabilityFinding", back_populates="scripts"
    )
    # Intel pipeline relationship (NEW)
    intel_finding: Mapped[Optional["IntelFinding"]] = relationship(
        "IntelFinding", back_populates="scripts",
        foreign_keys=[intel_finding_id],
    )

    def __repr__(self) -> str:
        return f"<GeneratedScript id={self.id!r} type={self.script_type!r} status={self.status!r}>"
