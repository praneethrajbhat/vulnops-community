"""
VulnOps — Audit Log Model & Action Constants
"""
import uuid as _uuid
from datetime import datetime
from typing import Optional
from sqlalchemy import String, DateTime, Text, ForeignKey, text as sa_text
from sqlalchemy.orm import Mapped, mapped_column
from app.models.base import Base


class AuditAction:
    # Auth
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"

    # Account security
    ACCOUNT_LOCKED = "account_locked"
    IP_BLOCKED = "ip_blocked"
    IP_DENIED = "ip_denied"
    HONEYPOT_TRIGGERED = "honeypot_triggered"

    # Password
    PASSWORD_RESET = "password_reset"
    PASSWORD_CHANGE_REQUIRED = "password_change_required"

    # User management
    USER_CREATED = "user_created"
    USER_DELETED = "user_deleted"
    USER_ACTIVATED = "user_activated"
    USER_DEACTIVATED = "user_deactivated"
    ROLE_CHANGED = "role_changed"

    # Uploads
    UPLOAD_DOWNLOADED = "upload_downloaded"
    UPLOAD_FILE_REMOVED = "upload_file_removed"
    UPLOAD_FILE_PURGED = "upload_file_purged"
    UPLOAD_SOFT_DELETED = "upload_soft_deleted"
    UPLOAD_HARD_DELETED = "upload_hard_deleted"
    RETENTION_POLICY_CHANGED = "retention_policy_changed"

    # TOTP 2FA (Phase 28)
    TOTP_SETUP_STARTED = "totp_setup_started"        # user opened setup wizard
    TOTP_ENABLED = "totp_enabled"                    # user completed setup and verified first code
    TOTP_DISABLED = "totp_disabled"                  # admin disabled TOTP for a user
    TOTP_REQUIRED_ON = "totp_required_on"            # admin turned on totp_required for user
    TOTP_REQUIRED_OFF = "totp_required_off"          # admin turned off totp_required for user
    TOTP_FAILED = "totp_failed"                      # user submitted wrong TOTP code
    TOTP_BYPASS_REMEMBER = "totp_bypass_remember"    # login skipped TOTP via valid remember-device token
    TOTP_REMEMBER_DEVICE = "totp_remember_device"    # user chose remember this device


class UserAuditLog(Base):
    __tablename__ = "user_audit_logs"

    user_id: Mapped[Optional[str]] = mapped_column(
        String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    actor_id: Mapped[Optional[str]] = mapped_column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    city: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=sa_text('now()')
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.utcnow(), nullable=False, index=True
    )
