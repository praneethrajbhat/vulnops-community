"""
VulnOps — Encryption Utility
AES-256-GCM encryption/decryption for AI API keys stored in DB.

Key format in DB: base64(nonce[12] + tag[16] + ciphertext)
ENCRYPTION_KEY env var: 32-byte hex string (64 hex chars)
"""
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.config import get_settings

settings = get_settings()


def _get_key() -> bytes:
    """Derive 32-byte AES key from ENCRYPTION_KEY env var."""
    hex_key = settings.ENCRYPTION_KEY.strip()
    try:
        key = bytes.fromhex(hex_key)
    except ValueError:
        # Fallback: use raw bytes (padded/truncated to 32)
        key = hex_key.encode()[:32].ljust(32, b"0")
    if len(key) != 32:
        raise ValueError(
            f"ENCRYPTION_KEY must be a 64-char hex string (32 bytes). Got {len(key)} bytes."
        )
    return key


def encrypt_key(plaintext: str) -> str:
    """
    Encrypt a plaintext API key.
    Returns base64-encoded string: nonce(12) + ciphertext+tag
    """
    key = _get_key()
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    raw = nonce + ciphertext  # ciphertext already includes 16-byte GCM tag
    return base64.b64encode(raw).decode()


def decrypt_key(encrypted: str) -> str:
    """
    Decrypt an encrypted API key from DB.
    Raises ValueError if decryption fails.
    """
    key = _get_key()
    aesgcm = AESGCM(key)
    try:
        raw = base64.b64decode(encrypted)
        nonce = raw[:12]
        ciphertext = raw[12:]
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode()
    except Exception as e:
        raise ValueError(f"Failed to decrypt key: {e}")


def make_preview(plaintext: str) -> str:
    """Return last 4 characters of key for UI display."""
    return f"...{plaintext[-4:]}" if len(plaintext) >= 4 else "****"
