"""
VulnOps — Audit Log Service
Stores audit events locally.
"""
import uuid
import json
import logging
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy.orm import Session
from app.models.audit_log import UserAuditLog, AuditAction

# Structured security logger
_audit_logger = logging.getLogger("vulnops.security")
if not _audit_logger.handlers:
    from app.config import get_settings as _get_settings
    from pathlib import Path

    _path = Path(_get_settings().AUDIT_LOG_FILE)
    _path.parent.mkdir(parents=True, exist_ok=True)
    _handler = logging.FileHandler(_path, delay=True)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _audit_logger.addHandler(_handler)
    _audit_logger.setLevel(logging.INFO)
    _audit_logger.propagate = False

SECURITY_ACTIONS = {
    AuditAction.HONEYPOT_TRIGGERED,
    AuditAction.IP_DENIED,
    AuditAction.ACCOUNT_LOCKED,
    AuditAction.LOGIN_FAILED,
    AuditAction.USER_DELETED,
    AuditAction.USER_CREATED,
    # TOTP security events
    AuditAction.TOTP_FAILED,
    AuditAction.TOTP_ENABLED,
    AuditAction.TOTP_DISABLED,
    AuditAction.TOTP_REQUIRED_ON,
    AuditAction.TOTP_REQUIRED_OFF,
    AuditAction.TOTP_BYPASS_REMEMBER,
}


def write_audit_log(
    db: Session,
    action: str,
    user_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    detail: Optional[str] = None,
    lookup_geo: bool = True,
) -> UserAuditLog:
    country, city = None, None
    log = UserAuditLog(
        id=str(uuid.uuid4()),
        user_id=user_id,
        actor_id=actor_id,
        action=action,
        ip_address=ip_address,
        user_agent=user_agent,
        country=country,
        city=city,
        detail=detail,
    )
    db.add(log)
    db.commit()

    # Write security events to the local audit file
    if action in SECURITY_ACTIONS:
        _audit_logger.info(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "project": "vulnops",
            "action": action,
            "user_id": user_id,
            "actor_id": actor_id,
            "ip_address": ip_address,
            "country": country,
            "city": city,
            "detail": detail,
        }))

    return log
