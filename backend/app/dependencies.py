"""
VulnOps — Dependencies
FastAPI dependency injection (Database, Auth, Tenant Context).
Includes per-request IP allowlist enforcement on all authenticated routes.
"""
from typing import Annotated
from datetime import datetime, timezone
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
import jwt
import ipaddress
from typing import Optional

from app.database import get_db
from app.config import get_settings
from app.services import auth_service
from app.models.user import User, UserRole

settings = get_settings()
security = HTTPBearer()

DB = Annotated[Session, Depends(get_db)]


def _is_ip_allowed(client_ip: str, allowed_ips_raw: Optional[str]) -> bool:
    if not allowed_ips_raw or not allowed_ips_raw.strip():
        return False
    try:
        client = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for entry in allowed_ips_raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if client in ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if client == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def _get_client_ip(request: Request) -> str:
    """P0 S17: trusted-proxy aware; never trusts client-supplied X-Forwarded-For."""
    from app.services.security.client_ip import client_ip

    return client_ip(request)


# Routes a restricted session (forced password change / MFA enrolment) may use.
RESTRICTED_SESSION_PATHS = frozenset({
    "/api/auth/me",
    "/api/auth/logout",
    "/api/auth/totp/setup",
    "/api/auth/totp/verify-setup",
    "/api/users/me/change-password",
})


def get_token_payload(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    try:
        payload = auth_service.decode_token(credentials.credentials)
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_current_user(
    request: Request,
    payload: dict = Depends(get_token_payload),
    db: Session = Depends(get_db)
) -> User:
    user_id: str = payload.get("sub")
    if user_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")

    user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    if organisation_archived(db, user):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Your organisation has been archived.")

    # --- P0 S12: revocation. Tokens without "tv" (pre-3b) are rejected. ---
    if payload.get("tv") is None or int(payload.get("tv")) != int(user.token_version or 0):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # --- P0 S10: restricted sessions (token scope OR the user's live state) ---
    restricted = payload.get("scope") != auth_service.SCOPE_FULL or bool(
        auth_service.session_restrictions(user))
    if restricted and request.url.path not in RESTRICTED_SESSION_PATHS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Complete the required password change or two-factor setup first.",
            headers={"X-VulnOps-Session": "restricted"},
        )

    # --- Per-request IP allowlist check ---
    client_ip = _get_client_ip(request)
    if not _is_ip_allowed(client_ip, user.allowed_ips):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: your IP address is not authorised for this account.",
        )

    # --- Lockout check (belt-and-suspenders for token replay after lockout) ---
    if user.locked_until:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) < locked_until:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is locked.",
            )

    from app.services.authz import enforce_demo_viewer

    enforce_demo_viewer(db, user, request.method, request.url.path)
    return user


def get_effective_tenant_id(current_user: User = Depends(get_current_user)) -> str:
    if current_user.tenant_id:
        return current_user.tenant_id
    if settings.is_single_tenant:
        tenant_id = settings.ONPREM_TENANT_ID
        if not tenant_id:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="ONPREM_TENANT_ID not configured",
            )
        return tenant_id
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Superadmin must specify a tenant context for this operation",
    )


def organisation_archived(db: Session, user: User) -> bool:
    """A superadmin archived the user's organisation (reversible): no sign-in, no API."""
    if not user.tenant_id:
        return False
    from app.models.tenant import Tenant
    t = db.get(Tenant, user.tenant_id)
    return t is not None and t.archived_at is not None


def require_superadmin(user: User = Depends(get_current_user)) -> User:
    if user.role != UserRole.SUPERADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Superadmin access required")
    return user


def require_tenant_admin(user: User = Depends(get_current_user)) -> User:
    if user.role not in [UserRole.SUPERADMIN, UserRole.TENANT_ADMIN]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant admin access required")
    return user


def set_tenant_context(request: Request, payload: dict = Depends(get_token_payload)):
    if settings.is_single_tenant:
        return
    tenant_id = payload.get("tenant_id")
    request.state.tenant_id = tenant_id


def get_tenant_id(request: Request, _=Depends(set_tenant_context)) -> str:
    tenant_id = getattr(request.state, "tenant_id", None)
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No tenant context established")
    return tenant_id
