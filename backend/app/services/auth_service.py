"""
VulnOps — Auth Service
Handles password hashing, JWT creation, and JWT validation.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from passlib.context import CryptContext

from app.config import get_settings

settings = get_settings()

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ── Password Helpers ──────────────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    return _pwd_context.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return _pwd_context.verify(plain, hashed)


# ── JWT Helpers ───────────────────────────────────────────────────────────────

SCOPE_FULL = "full"
SCOPE_RESTRICTED = "restricted"   # only password change / MFA enrolment (P0 S10)


def create_access_token(
    user_id: str,
    email: str,
    role: str,
    tenant_id: Optional[str],
    token_version: int = 0,
    scope: str = SCOPE_FULL,
) -> str:
    """Create a signed JWT access token.

    P0 batch 3b claims:
      tv    users.token_version at issue time; a mismatch means revoked (S12)
      scope "full" or "restricted" (S10)
      jti   unique token id (for audit correlation)
    """
    import uuid as _uuid

    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "tenant_id": tenant_id,
        "tv": int(token_version or 0),
        "scope": scope,
        "jti": _uuid.uuid4().hex,
        "iat": now,
        "exp": now + timedelta(hours=settings.JWT_EXPIRY_HOURS),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def session_restrictions(user) -> list[str]:
    """Why this user may only hold a restricted session right now."""
    reasons = []
    if user.must_change_password:
        reasons.append("password_change")
    if user.totp_required and not user.totp_enabled:
        reasons.append("mfa_enrolment")
    return reasons


def token_for_user(user) -> str:
    """Issue the right token for the user's current state."""
    scope = SCOPE_RESTRICTED if session_restrictions(user) else SCOPE_FULL
    role = user.role.value if hasattr(user.role, "value") else str(user.role)
    return create_access_token(user.id, user.email, role, user.tenant_id,
                               token_version=user.token_version or 0, scope=scope)


def revoke_sessions(user) -> None:
    """Invalidate every token issued to this user (caller commits)."""
    user.token_version = (user.token_version or 0) + 1


def decode_token(token: str) -> dict:
    """
    Decode and validate a JWT.
    Raises jwt.ExpiredSignatureError or jwt.InvalidTokenError on failure.
    """
    return jwt.decode(
        token,
        settings.JWT_SECRET,
        algorithms=[settings.JWT_ALGORITHM],
    )
