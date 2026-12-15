"""
ScriptFeedback model — stores admin feedback on generated scripts.
Each row represents one feedback entry (pasted Intune error) tied to a script.
Multiple entries per script form a feedback chain for iterative fixing.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, String, Text, Integer, DateTime, ForeignKey

from app.models.base import Base


class ScriptFeedback(Base):
    __tablename__ = "script_feedback"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    script_id = Column(
        String,
        ForeignKey("generated_scripts.id", ondelete="SET NULL"),
        nullable=True,   # matches DB: nullable, ON DELETE SET NULL
        index=True,
    )
    feedback_text = Column(Text, nullable=False)
    submitted_by = Column(
        String,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    finding_id = Column(
        String,
        ForeignKey("vulnerability_findings.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    generation_attempt = Column(Integer, nullable=False, default=1)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=True,
        default=lambda: datetime.now(timezone.utc),
    )
