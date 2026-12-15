"""
VulnOps — User Model
Supports both superadmin users (cross-tenant) and per-tenant client users.
TOTP 2FA columns added in Phase 28.
"""
from typing import Optional
from datetime import datetime
from sqlalchemy import String, Boolean, ForeignKey, Enum as SAEnum, Text, Integer, DateTime
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy import text as sa_text
import enum

from app.models.base import Base


class UserRole(str, enum.Enum):
    SUPERADMIN = "superadmin"
    TENANT_ADMIN = "tenant_admin"
    TENANT_USER = "tenant_user"


class User(Base):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    role: Mapped[UserRole] = mapped_column(
        SAEnum(UserRole, name="user_role"),
        default=UserRole.TENANT_USER,
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    tenant_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    tenant: Mapped[Optional["Tenant"]] = relationship("Tenant", back_populates="users")

    # ── Security columns ──────────────────────────────────────────────
    allowed_ips: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Explicit permission grants (P0 batch 3a), e.g. ["tracker.read_all"].
    # See app/services/authz.py for the allowed values.
    permissions: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list, server_default=sa_text("'[]'::jsonb")
    )

    # VM estate scope: True = no grant rows means "all estates" (set by a tenant admin
    # saving an empty grant list). False = restricted to the grant rows, possibly none.
    vm_all_estates: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True,
                                                 server_default=sa_text("true"))

    # ── TOTP 2FA columns (Phase 28) ───────────────────────────────────
    # totp_secret: base32 TOTP secret — encrypted at rest via app-level encryption
    totp_secret: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    # totp_enabled: user has completed setup and verified first code
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # totp_required: superadmin has mandated 2FA for this user
    totp_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # totp_verified_at: when the user first completed TOTP setup
    totp_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # remember_device_token: opaque token stored in frontend localStorage, compared on login
    remember_device_token: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    # remember_device_until: expiry for the remember-device token (60 days)
    remember_device_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # ── Session / secret hardening (P0 batch 3b) ──────────────────────
    # token_version: embedded in JWTs as "tv"; bumping it revokes all sessions.
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0,
                                               server_default=sa_text("0"))
    # remember_device_token_hash: SHA-256 of the remember-device token
    # (remember_device_token above is legacy and always NULL after 3b).
    remember_device_token_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    # totp_secret_enc / totp_pending_secret_enc: AES-GCM via app.utils.encryption
    # (totp_secret above is the legacy plaintext column, read until migrated).
    totp_secret_enc: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    totp_pending_secret_enc: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:
        return f"<User id={self.id!r} email={self.email!r} role={self.role!r}>"
