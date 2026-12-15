"""
Remember-device tokens (P0 S13).

Only the SHA-256 hash of the token is stored (users.remember_device_token_hash)
and comparison is constant-time. The raw token is returned to the browser once.
"""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

REMEMBER_DEVICE_DAYS = 60


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue(user) -> str:
    token = secrets.token_urlsafe(64)
    user.remember_device_token_hash = _hash(token)
    user.remember_device_token = None
    user.remember_device_until = datetime.now(timezone.utc) + timedelta(days=REMEMBER_DEVICE_DAYS)
    return token


def is_valid(user, token: Optional[str]) -> bool:
    if not token or not user.remember_device_token_hash or not user.remember_device_until:
        return False
    if not hmac.compare_digest(user.remember_device_token_hash, _hash(token)):
        return False
    expiry = user.remember_device_until
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) < expiry


def revoke(user) -> None:
    user.remember_device_token = None
    user.remember_device_token_hash = None
    user.remember_device_until = None
