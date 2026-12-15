"""
VulnOps — Users API
RBAC:
  superadmin   → full access, reset any non-superadmin password
  tenant_admin → list/view own tenant, reset tenant_user passwords only
  tenant_user  → no access

Phase 28: added PATCH /{user_id}/totp-required (superadmin only)
"""
import uuid
import secrets
import string
from typing import Optional
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.user import User, UserRole
from app.models.tenant import Tenant
from app.models.audit_log import UserAuditLog, AuditAction
from app.services.auth_service import hash_password
from app.services.audit_service import write_audit_log

router = APIRouter()


# ── Schemas ───────────────────────────────────────────────────────────────────

class UserOut(BaseModel):
    id: str
    email: str
    full_name: Optional[str]
    role: str
    is_active: bool
    tenant_id: Optional[str]
    tenant_name: Optional[str] = None
    last_login_at: Optional[datetime] = None
    allowed_ips: Optional[str] = None
    totp_enabled: bool = False
    totp_required: bool = False
    permissions: list[str] = []

    class Config:
        from_attributes = True


class AuditLogOut(BaseModel):
    id: str
    action: str
    ip_address: Optional[str]
    country: Optional[str]
    city: Optional[str]
    user_agent: Optional[str]
    detail: Optional[str]
    actor_id: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


class CreateUserRequest(BaseModel):
    email: EmailStr
    password: str
    full_name: Optional[str] = None
    role: UserRole = UserRole.TENANT_USER
    tenant_id: Optional[str] = None


class UpdateUserRequest(BaseModel):
    full_name: Optional[str] = None
    is_active: Optional[bool] = None
    role: Optional[UserRole] = None
    allowed_ips: Optional[str] = None
    permissions: Optional[list[str]] = None


class TotpRequiredRequest(BaseModel):
    totp_required: bool


class ResetPasswordResponse(BaseModel):
    temp_password: str
    message: str


# ── Helpers ───────────────────────────────────────────────────────────────────

def _require_min_tenant_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role == UserRole.SUPERADMIN:
        return current_user
    # A tenant admin must belong to an organisation: NULL == NULL would otherwise
    # match every platform account (Sweep 1 C9).
    if current_user.role == UserRole.TENANT_ADMIN and current_user.tenant_id:
        return current_user
    raise HTTPException(status_code=403, detail="Access denied.")


def _tenant_admin_may_view(actor: User, target: User) -> bool:
    return (actor.tenant_id is not None and target.tenant_id == actor.tenant_id
            and target.role != UserRole.SUPERADMIN)


def _tenant_admin_may_manage(actor: User, target: User) -> bool:
    """Tenant admins manage only tenant users of their own organisation (rank check, C17)."""
    return _tenant_admin_may_view(actor, target) and target.role == UserRole.TENANT_USER


def _require_tenant_for_role(db: Session, role: UserRole, tenant_id: Optional[str]) -> None:
    if role != UserRole.SUPERADMIN and (not tenant_id or db.get(Tenant, tenant_id) is None):
        raise HTTPException(status_code=422, detail="Tenant users and admins must belong to an existing organisation.")


def _require_superadmin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != UserRole.SUPERADMIN:
        raise HTTPException(status_code=403, detail="Superadmin access required.")
    return current_user


def _gen_temp_password(length: int = 12) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _enrich_user(user: User, db: Session) -> dict:
    tenant_name = None
    if user.tenant_id:
        t = db.get(Tenant, user.tenant_id)
        tenant_name = t.name if t else None
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role.value,
        "is_active": user.is_active,
        "allowed_ips": user.allowed_ips,
        "tenant_id": user.tenant_id,
        "tenant_name": tenant_name,
        "last_login_at": getattr(user, "last_login_at", None),
        "totp_enabled": getattr(user, "totp_enabled", False),
        "totp_required": getattr(user, "totp_required", False),
        "permissions": list(getattr(user, "permissions", None) or []),
    }


def _get_ip(request: Request) -> Optional[str]:
    """P0 S17: trusted-proxy aware; never trusts client-supplied X-Forwarded-For."""
    from app.services.security.client_ip import client_ip

    return client_ip(request)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_min_tenant_admin),
):
    if current_user.role == UserRole.SUPERADMIN:
        users = db.query(User).order_by(User.created_at.desc()).all()
    else:
        users = db.query(User).filter(
            User.tenant_id == current_user.tenant_id,
            User.role != UserRole.SUPERADMIN,
        ).order_by(User.created_at.desc()).all()
    return [_enrich_user(u, db) for u in users]


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: CreateUserRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_superadmin),
):
    if db.query(User).filter_by(email=body.email).first():
        raise HTTPException(status_code=409, detail=f"Email '{body.email}' already exists.")
    if len(body.password) < 12:
        raise HTTPException(status_code=422, detail="Password must be at least 12 characters.")
    _require_tenant_for_role(db, body.role, body.tenant_id)

    user = User(
        id=str(uuid.uuid4()),
        email=body.email,
        hashed_password=hash_password(body.password),
        full_name=body.full_name,
        role=body.role,
        is_active=True,
        tenant_id=body.tenant_id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    write_audit_log(db, action=AuditAction.USER_CREATED, user_id=user.id,
                    actor_id=current_user.id, ip_address=_get_ip(request),
                    detail=f"Created with role {body.role.value}", lookup_geo=False)

    return _enrich_user(user, db)


@router.get("/me/change-password", include_in_schema=False)
def noop(current_user: User = Depends(get_current_user)):
    # Placeholder to avoid route conflict with /{user_id} below.
    # P0: now authenticated (route inventory found it public).
    pass


@router.get("/{user_id}", response_model=UserOut)
def get_user(
    user_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_min_tenant_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if current_user.role == UserRole.TENANT_ADMIN and not _tenant_admin_may_view(current_user, user):
        raise HTTPException(status_code=403, detail="Access denied.")
    return _enrich_user(user, db)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: str,
    body: UpdateUserRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_min_tenant_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    if current_user.role == UserRole.TENANT_ADMIN:
        if body.role is not None:
            raise HTTPException(status_code=403, detail="Tenant admins cannot change roles.")
        if user.id == current_user.id:
            # own profile: name only
            if body.is_active is not None or body.allowed_ips is not None or body.permissions is not None:
                raise HTTPException(status_code=403, detail="You can only change your own name here.")
        elif not _tenant_admin_may_manage(current_user, user):
            raise HTTPException(status_code=403, detail="Access denied.")

    if body.role is not None and body.role != user.role:
        _require_tenant_for_role(db, body.role, user.tenant_id)

    if user.id == current_user.id and body.is_active is False:
        raise HTTPException(status_code=400, detail="Cannot deactivate your own account.")

    if body.full_name is not None:
        user.full_name = body.full_name

    if body.is_active is not None:
        if body.is_active is False and user.is_active:
            from app.services.auth_service import revoke_sessions

            revoke_sessions(user)      # P0 S12
        user.is_active = body.is_active
        action = AuditAction.USER_ACTIVATED if body.is_active else AuditAction.USER_DEACTIVATED
        write_audit_log(db, action=action, user_id=user.id, actor_id=current_user.id,
                        ip_address=_get_ip(request), lookup_geo=False)

    if body.role is not None and body.role != user.role:
        from app.services.auth_service import revoke_sessions

        old_role = user.role
        user.role = body.role
        revoke_sessions(user)          # P0 S12: tokens carry the old role
        write_audit_log(db, action=AuditAction.ROLE_CHANGED, user_id=user.id,
                        actor_id=current_user.id, ip_address=_get_ip(request),
                        detail=f"{old_role.value} → {body.role.value}", lookup_geo=False)

    if body.allowed_ips is not None:
        role = current_user.role if isinstance(current_user.role, str) else current_user.role.value
        if role.upper() != "SUPERADMIN":
            raise HTTPException(status_code=403, detail="Only superadmin can change allowed IPs.")
        ip = body.allowed_ips.strip()
        user.allowed_ips = ip if ip else None

    if body.permissions is not None:
        from app.services.authz import validate_permissions

        new_perms = validate_permissions(body.permissions)
        if sorted(new_perms) != sorted(user.permissions or []):
            write_audit_log(db, action=AuditAction.ROLE_CHANGED, user_id=user.id,
                            actor_id=current_user.id, ip_address=_get_ip(request),
                            detail=f"permissions: {sorted(user.permissions or [])} -> {sorted(new_perms)}",
                            lookup_geo=False)
            user.permissions = new_perms

    db.commit()
    db.refresh(user)
    return _enrich_user(user, db)


@router.patch("/{user_id}/totp-required", response_model=UserOut)
def set_totp_required(
    user_id: str,
    body: TotpRequiredRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_superadmin),
):
    """
    Superadmin toggle: enable or disable the 2FA requirement for a user.
    Turning ON sets totp_required=True — user will be blocked by setup wizard on next login.
    Turning OFF sets totp_required=False AND clears totp_enabled/secret (full reset).
    """
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot change your own 2FA requirement via this endpoint.")

    target.totp_required = body.totp_required

    if not body.totp_required:
        # Turning off — wipe TOTP state entirely
        target.totp_secret = None
        target.totp_enabled = False
        target.totp_verified_at = None
        target.remember_device_token = None
        target.remember_device_until = None

    db.commit()
    db.refresh(target)

    action = AuditAction.TOTP_REQUIRED_ON if body.totp_required else AuditAction.TOTP_REQUIRED_OFF
    write_audit_log(
        db, action=action,
        user_id=target.id, actor_id=current_user.id,
        ip_address=_get_ip(request),
        detail=f"2FA requirement {'enabled' if body.totp_required else 'disabled'} for {target.email} by {current_user.email}",
        lookup_geo=False,
    )

    return _enrich_user(target, db)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_superadmin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account.")

    write_audit_log(db, action=AuditAction.USER_DELETED, user_id=user.id,
                    actor_id=current_user.id, detail=f"Deleted {user.email}",
                    ip_address=_get_ip(request), lookup_geo=False)
    db.delete(user)
    db.commit()


@router.post("/{user_id}/reset-password", response_model=ResetPasswordResponse)
def reset_password(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_min_tenant_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Use profile settings to change your own password.")

    if current_user.role == UserRole.TENANT_ADMIN:
        if not _tenant_admin_may_view(current_user, user):
            raise HTTPException(status_code=403, detail="Access denied.")
        if not _tenant_admin_may_manage(current_user, user):
            raise HTTPException(status_code=403, detail="Tenant admins can only reset tenant user passwords.")

    if current_user.role == UserRole.SUPERADMIN and user.role == UserRole.SUPERADMIN:
        raise HTTPException(status_code=403, detail="Cannot reset another superadmin's password.")

    from app.services.auth_service import revoke_sessions
    from app.services.security import remember_device

    temp_pw = _gen_temp_password()
    user.hashed_password = hash_password(temp_pw)
    user.must_change_password = True
    user.failed_login_count = 0
    user.locked_until = None
    revoke_sessions(user)              # P0 S12
    remember_device.revoke(user)
    db.commit()

    write_audit_log(db, action=AuditAction.PASSWORD_RESET, user_id=user.id,
                    actor_id=current_user.id, ip_address=_get_ip(request),
                    detail=f"Reset by {current_user.email}", lookup_geo=False)

    return {
        "temp_password": temp_pw,
        "message": f"Password reset for {user.email}. Share securely — not shown again.",
    }


@router.get("/{user_id}/audit-logs", response_model=list[AuditLogOut])
def get_audit_logs(
    user_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(_require_min_tenant_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if current_user.role == UserRole.TENANT_ADMIN and not _tenant_admin_may_view(current_user, user):
        raise HTTPException(status_code=403, detail="Access denied.")

    return (
        db.query(UserAuditLog)
        .filter(UserAuditLog.user_id == user_id)
        .order_by(UserAuditLog.created_at.desc())
        .limit(100)
        .all()
    )


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


@router.post("/me/change-password")
def change_password(
    body: ChangePasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from app.services.auth_service import verify_password, hash_password
    if not verify_password(body.current_password, current_user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    if len(body.new_password) < 12:
        raise HTTPException(status_code=400, detail="New password must be at least 12 characters.")
    if body.current_password == body.new_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")
    from app.services.auth_service import revoke_sessions, session_restrictions, token_for_user

    current_user.hashed_password = hash_password(body.new_password)
    current_user.must_change_password = False
    revoke_sessions(current_user)      # P0 S12: sign out every other session
    db.commit()
    write_audit_log(
        db,
        action=AuditAction.PASSWORD_RESET,
        user_id=current_user.id,
        actor_id=current_user.id,
        ip_address=_get_ip(request),
        detail="User changed own password",
        lookup_geo=False,
    )
    # A fresh token for this session (restricted if MFA enrolment is still due).
    return {
        "message": "Password changed successfully.",
        "access_token": token_for_user(current_user),
        "token_type": "bearer",
        "session_restrictions": session_restrictions(current_user),
    }
