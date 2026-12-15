"""
TOTP secret storage (P0 S13).

Secrets are stored AES-256-GCM encrypted with the existing ENCRYPTION_KEY
helper (app/utils/encryption.py) in users.totp_secret_enc. The legacy
plaintext column users.totp_secret is still READ until the one-off script
scripts/p0_encrypt_totp_secrets.py has migrated existing rows, and is
cleared on every write. A secret being set up (or replaced) lives in
users.totp_pending_secret_enc until it is verified.
"""
from typing import Optional

from app.utils.encryption import decrypt_key, encrypt_key


def active_secret(user) -> Optional[str]:
    if getattr(user, "totp_secret_enc", None):
        return decrypt_key(user.totp_secret_enc)
    return user.totp_secret or None


def pending_secret(user) -> Optional[str]:
    enc = getattr(user, "totp_pending_secret_enc", None)
    return decrypt_key(enc) if enc else None


def set_pending(user, secret: str) -> None:
    user.totp_pending_secret_enc = encrypt_key(secret)


def promote_pending(user) -> None:
    """Make the verified pending secret the active one."""
    user.totp_secret_enc = user.totp_pending_secret_enc
    user.totp_pending_secret_enc = None
    user.totp_secret = None


def clear(user) -> None:
    user.totp_secret = None
    user.totp_secret_enc = None
    user.totp_pending_secret_enc = None
