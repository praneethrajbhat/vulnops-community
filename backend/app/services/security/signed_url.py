"""
Short-lived signed URLs for deployment-note images (P0 S08).

<img> tags cannot send the Bearer token, so the notes API returns image URLs
carrying an expiry and an HMAC-SHA256 signature over (tenant, file, expiry).
The signing key is derived from JWT_SECRET with a fixed label (key
separation), so no new secret has to be provisioned.
"""
import hashlib
import hmac
import time

from app.config import get_settings

DEFAULT_TTL_SECONDS = 3600
_LABEL = b"vulnops/notes-image-url/v1"


def _key() -> bytes:
    return hmac.new(get_settings().JWT_SECRET.encode(), _LABEL, hashlib.sha256).digest()


def _mac(tenant_id: str, filename: str, exp: int) -> str:
    msg = f"{tenant_id}/{filename}/{exp}".encode()
    return hmac.new(_key(), msg, hashlib.sha256).hexdigest()


def sign(tenant_id: str, filename: str, ttl: int = DEFAULT_TTL_SECONDS, now: float = None) -> str:
    exp = int((now if now is not None else time.time()) + ttl)
    return f"/api/notes/images/{tenant_id}/{filename}?exp={exp}&sig={_mac(tenant_id, filename, exp)}"


def verify(tenant_id: str, filename: str, exp: str, sig: str, now: float = None) -> bool:
    try:
        exp_i = int(exp)
    except (TypeError, ValueError):
        return False
    if exp_i < int(now if now is not None else time.time()):
        return False
    return hmac.compare_digest(_mac(tenant_id, filename, exp_i), sig or "")
