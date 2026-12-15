"""
VulnOps — AI Key Model
Stores encrypted AI API keys (Claude, OpenAI, Gemini) per tenant.
Keys are AES-256-GCM encrypted before being written to DB.
They are NEVER returned in plain text via the API — only a masked preview.
"""
from typing import Optional
from sqlalchemy import String, ForeignKey, Boolean, Enum as SAEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship
import enum

from app.models.base import Base


class AIProvider(str, enum.Enum):
    CLAUDE = "claude"
    OPENAI = "openai"
    GEMINI = "gemini"


class AIKey(Base):
    __tablename__ = "ai_keys"

    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    tenant: Mapped["Tenant"] = relationship("Tenant", back_populates="ai_keys")

    provider: Mapped[AIProvider] = mapped_column(
        SAEnum(AIProvider, name="ai_provider"),
        nullable=False,
    )

    # Model identifier to use for this provider (e.g. "claude-3-7-sonnet-20250219")
    model_name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    # AES-256-GCM encrypted key: base64(nonce + tag + ciphertext)
    encrypted_key: Mapped[str] = mapped_column(String(2000), nullable=False)

    # Last 4 chars of the original key for UI display (never the full key)
    key_preview: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Which tenant user saved this key
    created_by: Mapped[Optional[str]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    def __repr__(self) -> str:
        return f"<AIKey id={self.id!r} provider={self.provider!r} tenant={self.tenant_id!r}>"
