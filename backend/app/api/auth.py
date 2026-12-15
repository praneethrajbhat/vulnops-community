"""
VulnOps — Auth API Endpoints
Includes: login rate limiting, account lockout, per-user IP allowlist,
must_change_password flag, TOTP 2FA with remember-device (Phase 28).

TOTP login flow:
  1. POST /login with {email, password} — if totp_required and not bypassed:
     returns 200 {"status": "totp_required"} — no token issued
  2. Frontend shows TOTP field inline
  3. POST /login again with {email, password, totp_code, remember_device?}
     — if code valid: issues JWT, optionally issues remember_device_token
  4. Subsequent logins: POST /login with {email, password, remember_device_token}
     — if token valid and not expired: bypasses TOTP

TOTP setup flow (triggered by blocking modal on first login after totp_required set):
  1. POST /totp/setup — generates secret, returns QR URI + base64 PNG
  2. POST /totp/verify-setup {code} — verifies first code, activates TOTP
"""
import io
import base64
import secrets
import uuid as _uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

import pyotp
import qrcode
from fastapi import APIRouter, HTTPException, Request, status, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr
import ipaddress

from sqlalchemy import case as sa_case, func as sa_func, update as sa_update

from app.dependencies import DB, get_current_user, User
from app.services.auth_service import verify_password, token_for_user, revoke_sessions
from app.services.security import remember_device, totp_secrets
from app.services.security.client_ip import client_ip
from app.services.audit_service import write_audit_log
from app.models.user import User as UserModel
from app.models.audit_log import AuditAction

router = APIRouter()

MAX_FAILED_ATTEMPTS = 3
LOCKOUT_MINUTES = 20
REMEMBER_DEVICE_DAYS = remember_device.REMEMBER_DEVICE_DAYS
APP_NAME = "VulnOps"


# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_client_ip(request: Request) -> str:
    """P0 S17: trusted-proxy aware (see app/services/security/client_ip.py)."""
    return client_ip(request)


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


def _is_remember_device_valid(user: UserModel, token: Optional[str]) -> bool:
    """P0 S13: hashed, constant-time comparison."""
    return remember_device.is_valid(user, token)


def _active_secret_or_none(user: UserModel):
    """Active TOTP secret; None (fail closed, logged) if it cannot be decrypted,
    e.g. after an ENCRYPTION_KEY change."""
    try:
        return totp_secrets.active_secret(user)
    except ValueError:
        import logging
        logging.getLogger("vulnops.security").error(
            "TOTP secret for user %s could not be decrypted (ENCRYPTION_KEY changed?)", user.id)
        return None


def _session_response(user: UserModel, **extra) -> dict:
    """Token + user payload for the user's current state (full or restricted)."""
    from app.services.auth_service import session_restrictions

    return {
        "access_token": token_for_user(user),
        "token_type": "bearer",
        "session_restrictions": session_restrictions(user),
        "user": _user_payload(user),
        **extra,
    }


def _user_payload(user: UserModel) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role.value,
        "tenant_id": user.tenant_id,
        "must_change_password": user.must_change_password,
        "totp_required": user.totp_required,
        "totp_enabled": user.totp_enabled,
    }


def _generate_totp_qr(secret: str, email: str) -> str:
    """Generate a base64-encoded PNG QR code for Google Authenticator."""
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=email,
        issuer_name=APP_NAME,
    )
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


def _log_honeypot(db, user_id, ip, ua, email, reason, request: Request):
    import json
    fingerprint = {
        "accept": request.headers.get("Accept", ""),
        "accept_language": request.headers.get("Accept-Language", ""),
        "accept_encoding": request.headers.get("Accept-Encoding", ""),
        "referer": request.headers.get("Referer", ""),
        "origin": request.headers.get("Origin", ""),
        "connection": request.headers.get("Connection", ""),
        "sec_fetch_site": request.headers.get("Sec-Fetch-Site", ""),
        "sec_fetch_mode": request.headers.get("Sec-Fetch-Mode", ""),
        "x_requested_with": request.headers.get("X-Requested-With", ""),
    }
    detail = json.dumps({
        "event_type": "HONEYPOT_TRIGGERED",
        "severity": "HIGH",
        "email_attempted": email,
        "trigger_reason": reason,
        "fingerprint_headers": fingerprint,
        "session_id": str(_uuid.uuid4()),
    })
    write_audit_log(
        db,
        action=AuditAction.HONEYPOT_TRIGGERED,
        user_id=user_id,
        ip_address=ip,
        user_agent=ua,
        detail=detail,
    )


# ── Schemas ───────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    totp_code: Optional[str] = None
    remember_device: bool = False
    remember_device_token: Optional[str] = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict
    remember_device_token: Optional[str] = None


class TotpVerifySetupRequest(BaseModel):
    code: str


class TotpSetupRequest(BaseModel):
    """Required only when replacing an active authenticator (P0 S11)."""
    current_password: Optional[str] = None
    totp_code: Optional[str] = None


# ── Login ─────────────────────────────────────────────────────────────────────

def _reserve_attempt(db, user_id: str) -> Optional[int]:
    """Atomically count one guess. Returns the new failure count, or None when the
    account is locked. Reaching MAX_FAILED_ATTEMPTS sets the lock in the same
    statement; an expired lock starts a fresh window."""
    now = datetime.now(timezone.utc)
    expired = (UserModel.locked_until.isnot(None)) & (UserModel.locked_until <= now)
    new_count = sa_case((expired, 1), else_=UserModel.failed_login_count + 1)
    row = db.execute(
        sa_update(UserModel)
        .where(UserModel.id == user_id, (UserModel.locked_until.is_(None)) | (UserModel.locked_until <= now))
        .values(failed_login_count=new_count,
                locked_until=sa_case((new_count >= MAX_FAILED_ATTEMPTS, now + timedelta(minutes=LOCKOUT_MINUTES)),
                                     else_=None))
        .returning(UserModel.failed_login_count)
        .execution_options(synchronize_session=False)
    ).first()
    db.commit()
    return None if row is None else row[0]


def _release_attempt(db, user_id: str) -> None:
    """Give back an attempt reserved for a guess that turned out correct."""
    db.execute(
        sa_update(UserModel).where(UserModel.id == user_id)
        .values(failed_login_count=sa_func.greatest(UserModel.failed_login_count - 1, 0),
                locked_until=sa_case((UserModel.failed_login_count - 1 < MAX_FAILED_ATTEMPTS, None),
                                     else_=UserModel.locked_until))
        .execution_options(synchronize_session=False)
    )
    db.commit()


@router.post("/login")
def login(req: LoginRequest, request: Request, db: DB):
    ip = _get_client_ip(request)
    ua = request.headers.get("User-Agent", "")

    user = db.query(UserModel).filter(
        UserModel.email == req.email,
        UserModel.is_active == True,
    ).first()

    # ── Lockout + password check ──────────────────────────────────────
    # Sweep 1 C18: each guess first reserves an attempt atomically in the DB, so
    # concurrent requests cannot all read the same failed_login_count and bypass
    # the lockout. At most MAX_FAILED_ATTEMPTS guesses are evaluated per window.
    if user:
        reserved = _reserve_attempt(db, user.id)
        if reserved is None:                       # currently locked
            _log_honeypot(db, user.id, ip, ua, req.email, "account_locked", request)
            return JSONResponse(status_code=200, content={"status": "ok", "token": "loading", "session": str(_uuid.uuid4())})

    if not user or not verify_password(req.password, user.hashed_password):
        if user and reserved >= MAX_FAILED_ATTEMPTS:
            write_audit_log(db, action=AuditAction.ACCOUNT_LOCKED, user_id=user.id,
                            ip_address=ip, user_agent=ua,
                            detail=f"Account locked after {MAX_FAILED_ATTEMPTS} failed attempts.")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account locked after {MAX_FAILED_ATTEMPTS} failed attempts. Try again in {LOCKOUT_MINUTES} minutes.",
            )
        write_audit_log(db, action=AuditAction.LOGIN_FAILED,
                        user_id=user.id if user else None,
                        ip_address=ip, user_agent=ua,
                        detail=f"Failed login attempt for {req.email}")
        if not user:
            _log_honeypot(db, None, ip, ua, req.email, "unknown_email", request)
            return JSONResponse(status_code=200, content={"status": "ok", "token": "loading", "session": str(_uuid.uuid4())})
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    # Correct password: give the reserved attempt back (an authenticator code, if
    # needed, reserves its own attempt below).
    _release_attempt(db, user.id)

    # ── Archived organisation (superadmin archive is reversible) ──────
    from app.dependencies import organisation_archived
    if organisation_archived(db, user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Your organisation has been archived. Contact your administrator.")

    # ── IP allowlist ──────────────────────────────────────────────────
    if not _is_ip_allowed(ip, user.allowed_ips):
        _log_honeypot(db, user.id, ip, ua, req.email, "ip_denied", request)
        return JSONResponse(status_code=200, content={"status": "ok", "token": "loading", "session": str(_uuid.uuid4())})

    # ── TOTP check ────────────────────────────────────────────────────
    # P0 S22: an enabled authenticator is always enforced (previously only
    # when totp_required was also set).
    # P0 S10: totp_required=True AND totp_enabled=False issues a RESTRICTED
    # token that can only reach the enrolment endpoints.
    if user.totp_enabled:
        # Check remember-device bypass first
        if _is_remember_device_valid(user, req.remember_device_token):
            write_audit_log(db, action=AuditAction.TOTP_BYPASS_REMEMBER,
                            user_id=user.id, ip_address=ip, user_agent=ua,
                            detail="Login via valid remember-device token", lookup_geo=False)
        else:
            # Need a TOTP code
            if not req.totp_code:
                # Password was correct — tell frontend to show TOTP field
                return JSONResponse(status_code=200, content={"status": "totp_required"})

            reserved = _reserve_attempt(db, user.id)
            if reserved is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Account locked after {MAX_FAILED_ATTEMPTS} failed attempts. Try again in {LOCKOUT_MINUTES} minutes.",
                )
            secret = _active_secret_or_none(user)
            totp = pyotp.TOTP(secret) if secret else None
            # valid_window=1 allows ±30s clock drift
            if not totp or not totp.verify(req.totp_code.strip(), valid_window=1):
                write_audit_log(db, action=AuditAction.TOTP_FAILED,
                                user_id=user.id, ip_address=ip, user_agent=ua,
                                detail="Invalid TOTP code submitted at login")
                # Wrong codes count toward the same lockout as wrong passwords.
                if reserved >= MAX_FAILED_ATTEMPTS:
                    write_audit_log(db, action=AuditAction.ACCOUNT_LOCKED, user_id=user.id,
                                    ip_address=ip, user_agent=ua,
                                    detail=f"Account locked after {MAX_FAILED_ATTEMPTS} failed authenticator codes.")
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"Account locked after {MAX_FAILED_ATTEMPTS} failed attempts. Try again in {LOCKOUT_MINUTES} minutes.",
                    )
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid authenticator code. Please try again.",
                )

    # ── Success — reset counters ──────────────────────────────────────
    db.execute(sa_update(UserModel).where(UserModel.id == user.id)
               .values(failed_login_count=0, locked_until=None))
    db.refresh(user)
    user.last_login_at = datetime.now(timezone.utc)

    # ── Remember device ───────────────────────────────────────────────
    new_remember_token = None
    if req.remember_device and user.totp_enabled:
        new_remember_token = remember_device.issue(user)
        write_audit_log(db, action=AuditAction.TOTP_REMEMBER_DEVICE,
                        user_id=user.id, ip_address=ip, user_agent=ua,
                        detail=f"Device remembered for {REMEMBER_DEVICE_DAYS} days", lookup_geo=False)

    db.commit()

    write_audit_log(db, action=AuditAction.LOGIN_SUCCESS,
                    user_id=user.id, ip_address=ip, user_agent=ua)

    return _session_response(user, remember_device_token=new_remember_token)


# ── GET /me ───────────────────────────────────────────────────────────────────

@router.get("/me")
def get_me(user: User = Depends(get_current_user)):
    return _user_payload(user)


@router.post("/logout")
def logout(request: Request, db: DB, user: User = Depends(get_current_user)):
    """P0 S12: server-side sign-out. Revokes every session of this user
    (all devices). Remember-device trust for TOTP is kept."""
    revoke_sessions(user)
    db.commit()
    write_audit_log(db, action=AuditAction.LOGOUT, user_id=user.id,
                    ip_address=_get_client_ip(request),
                    user_agent=request.headers.get("User-Agent", ""), lookup_geo=False)
    return {"message": "Signed out."}


# ── TOTP setup — authenticated endpoints ─────────────────────────────────────

@router.post("/totp/setup")
def totp_setup(
    request: Request,
    db: DB,
    body: Optional[TotpSetupRequest] = None,
    current_user: User = Depends(get_current_user),
):
    """
    Start (or restart) authenticator setup and return a provisioning QR code.

    P0 S11: the new secret is stored as PENDING; the active secret and
    totp_enabled are untouched until /totp/verify-setup succeeds. Replacing an
    ACTIVE authenticator requires the current password and a current code.
    """
    ip = _get_client_ip(request)
    ua = request.headers.get("User-Agent", "")

    body = body or TotpSetupRequest()
    forced_enrolment = bool(current_user.totp_required and not current_user.totp_enabled)
    if not current_user.totp_enabled and not forced_enrolment:
        # P0 review: voluntarily enabling MFA on a normal session must confirm
        # the password, so a stolen token cannot enrol an attacker's
        # authenticator and lock the real user out.
        if not body.current_password or not verify_password(body.current_password,
                                                            current_user.hashed_password):
            write_audit_log(db, action=AuditAction.TOTP_FAILED, user_id=current_user.id,
                            ip_address=ip, user_agent=ua,
                            detail="Authenticator setup refused: bad password", lookup_geo=False)
            raise HTTPException(status_code=403,
                                detail="Current password is required to set up two-factor authentication.")
    if current_user.totp_enabled:
        if not body.current_password or not verify_password(body.current_password,
                                                            current_user.hashed_password):
            write_audit_log(db, action=AuditAction.TOTP_FAILED, user_id=current_user.id,
                            ip_address=ip, user_agent=ua,
                            detail="Authenticator replacement refused: bad password", lookup_geo=False)
            raise HTTPException(status_code=403,
                                detail="Current password and authenticator code are required to replace two-factor authentication.")
        secret_now = _active_secret_or_none(current_user)
        if not body.totp_code or not secret_now or not pyotp.TOTP(secret_now).verify(
                body.totp_code.strip(), valid_window=1):
            write_audit_log(db, action=AuditAction.TOTP_FAILED, user_id=current_user.id,
                            ip_address=ip, user_agent=ua,
                            detail="Authenticator replacement refused: bad code", lookup_geo=False)
            raise HTTPException(status_code=403,
                                detail="Current password and authenticator code are required to replace two-factor authentication.")

    secret = pyotp.random_base32()
    totp_secrets.set_pending(current_user, secret)
    db.commit()

    qr_b64 = _generate_totp_qr(secret, current_user.email)

    write_audit_log(db, action=AuditAction.TOTP_SETUP_STARTED,
                    user_id=current_user.id, ip_address=ip, user_agent=ua,
                    detail=("TOTP replacement initiated" if current_user.totp_enabled
                            else "TOTP setup initiated") + " — pending secret generated",
                    lookup_geo=False)

    return {
        "secret": secret,
        "qr_code": f"data:image/png;base64,{qr_b64}",
        "instructions": "Scan the QR code with Google Authenticator, then enter the 6-digit code to verify.",
    }


@router.post("/totp/verify-setup")
def totp_verify_setup(
    body: TotpVerifySetupRequest,
    request: Request,
    db: DB,
    current_user: User = Depends(get_current_user),
):
    """
    Verify the first code from the PENDING secret, then activate it.
    P0 S11/S12: activation revokes every other session and remembered device,
    and returns a fresh token for this session.
    """
    ip = _get_client_ip(request)
    ua = request.headers.get("User-Agent", "")

    pending = totp_secrets.pending_secret(current_user)
    if not pending:
        raise HTTPException(status_code=400, detail="No TOTP setup in progress. Call /totp/setup first.")

    if not pyotp.TOTP(pending).verify(body.code.strip(), valid_window=1):
        write_audit_log(db, action=AuditAction.TOTP_FAILED,
                        user_id=current_user.id, ip_address=ip, user_agent=ua,
                        detail="Wrong code during TOTP setup verification")
        raise HTTPException(status_code=400, detail="Invalid code. Check your authenticator app and try again.")

    replacing = bool(current_user.totp_enabled)
    totp_secrets.promote_pending(current_user)
    current_user.totp_enabled = True
    current_user.totp_verified_at = datetime.now(timezone.utc)
    remember_device.revoke(current_user)
    revoke_sessions(current_user)
    db.commit()

    write_audit_log(db, action=AuditAction.TOTP_ENABLED,
                    user_id=current_user.id, ip_address=ip, user_agent=ua,
                    detail="TOTP authenticator replaced" if replacing else "TOTP 2FA successfully enabled")

    return _session_response(current_user,
                             message="Two-factor authentication is now active on your account.")


@router.post("/totp/disable/{user_id}")
def totp_disable(
    user_id: str,
    request: Request,
    db: DB,
    current_user: User = Depends(get_current_user),
):
    """
    Admin-only: disable TOTP for a user and wipe the secret.
    Used when a user loses their authenticator and has no backup.
    Forces totp_required=False as well so the user can log in again.
    """
    ip = _get_client_ip(request)
    ua = request.headers.get("User-Agent", "")

    from app.services.authz import is_superadmin

    if not is_superadmin(current_user):
        raise HTTPException(status_code=403, detail="Only superadmin can disable 2FA for another user.")

    target = db.get(UserModel, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    totp_secrets.clear(target)
    target.totp_enabled = False
    target.totp_required = False
    target.totp_verified_at = None
    remember_device.revoke(target)
    revoke_sessions(target)          # P0 S12
    db.commit()

    write_audit_log(db, action=AuditAction.TOTP_DISABLED,
                    user_id=target.id, actor_id=current_user.id,
                    ip_address=ip, user_agent=ua,
                    detail=f"2FA disabled by superadmin {current_user.email}", lookup_geo=False)

    return {"message": f"2FA disabled for {target.email}. They can log in with password only."}


# ── Honeypot ──────────────────────────────────────────────────────────────────

@router.get("/verify-session")
def verify_session():
    """Honeypot endpoint — always returns fake IIS 500."""
    from fastapi.responses import HTMLResponse
    request_id = str(_uuid.uuid4()).upper()
    html = f"""<!DOCTYPE html>
<html>
<head><title>500 - Internal Server Error</title></head>
<body>
<h2>500 - Internal server error.</h2>
<h3>There is a problem with the resource you are looking for, and it cannot be displayed.</h3>
<hr>
<table>
<tr><td><b>Server Error in Application</b></td></tr>
<tr><td>Microsoft-IIS/10.0</td></tr>
<tr><td>ASP.NET Core Module V2 Handler</td></tr>
<tr><td>Request ID: {request_id}</td></tr>
<tr><td>Correlation ID: {str(_uuid.uuid4()).upper()}</td></tr>
</table>
</body>
</html>"""
    return HTMLResponse(content=html, status_code=500)
