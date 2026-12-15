"""
VulnOps — Application Configuration
Reads from environment variables / .env file.
Supports DEPLOYMENT_MODE=saas|onprem and TENANT_MODE=multi|single.
"""
from functools import lru_cache
from typing import Literal, List

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Deployment Mode ─────────────────────────────────────────────
    DEPLOYMENT_MODE: Literal["saas", "onprem"] = "saas"
    TENANT_MODE: Literal["multi", "single"] = "multi"

    # ── Database ────────────────────────────────────────────────────
    DATABASE_URL: str = ""

    # ── JWT / Auth ──────────────────────────────────────────────────
    JWT_SECRET: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRY_HOURS: int = 8

    # ── Application ─────────────────────────────────────────────────
    APP_ENV: Literal["development", "production"] = "production"
    APP_MODE: Literal["standard", "demo"] = "standard"
    # SQL statement logging (with parameters) is opt-in: it would copy user and
    # client data into service logs. Previously implied by APP_ENV=development.
    SQL_ECHO: bool = False
    PLATFORM_PRODUCT_NAME: str = "VulnOps Community Edition"
    APP_PORT: int = 8001
    FRONTEND_URL: str = "http://localhost:3001"
    CORS_ORIGINS: str = "http://localhost:3001"

    # ── Logging ──────────────────────────────────────────────────────
    LOG_LEVEL: str = "INFO"
    AUDIT_LOG_FILE: str = "var/audit.log"

    # ── Filesystem paths & service endpoints ─────────────────────────
    APP_ROOT: str = "var"
    UPLOAD_DIR: str = "var/uploads"
    NOTES_DIR: str = "var/notes"
    SCRIPTS_DIR: str = ""  # empty = backend/generated_scripts (script_file_manager default)
    BACKUP_DIR: str = "var/backups"
    BEAT_SCHEDULE_FILE: str = "var/celerybeat-schedule"
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    # Vulnerability Manager upload staging (parsed files awaiting Save).
    # Server-side only, deleted on save/cancel. Default sits beside the app.
    VM_STAGING_DIR: str = "var/staging"
    VM_MAX_UPLOAD_BYTES: int = 300 * 1024 * 1024
    # Parsing keeps every row in memory (~350-650 B RSS per row), so bound rows,
    # not just bytes, and bound what a tenant may have staged at once.
    VM_MAX_ROWS: int = 2_000_000
    VM_STAGING_QUOTA_BYTES: int = 3 * 1024 * 1024 * 1024
    VM_MAX_OPEN_BATCHES: int = 10
    VM_INTEGRATIONS_SCHEDULE_ENABLED: bool = False

    # ── IP Allowlist (on-prem only) ──────────────────────────────────
    ALLOWED_IPS: str = ""  # comma-separated; empty = allow all

    # ── Encryption (for integration credentials and MFA) ───────────────────────
    # 32-byte hex key for AES-256-GCM.  Generate: openssl rand -hex 32
    ENCRYPTION_KEY: str = ""

    # ── On-prem fixed tenant ID ───────────────────────────────────────
    # When TENANT_MODE=single this UUID is used for the single tenant.
    ONPREM_TENANT_ID: str = "00000000-0000-0000-0000-000000000001"

    # ──────────────────────────────────────────────────────────────────
    # Derived helpers (not env vars)
    # ──────────────────────────────────────────────────────────────────
    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def allowed_ips_list(self) -> List[str]:
        return [ip.strip() for ip in self.ALLOWED_IPS.split(",") if ip.strip()]

    @property
    def is_onprem(self) -> bool:
        return self.DEPLOYMENT_MODE == "onprem"

    @property
    def is_single_tenant(self) -> bool:
        return self.TENANT_MODE == "single"


    @model_validator(mode="after")
    def _check_insecure_defaults(self) -> "Settings":
        if not self.DATABASE_URL or "changeme" in self.DATABASE_URL:
            raise ValueError("Set DATABASE_URL for this installation")
        if len(self.JWT_SECRET.encode()) < 32:
            raise ValueError("Set JWT_SECRET to an independently generated secret")
        if len(self.ENCRYPTION_KEY) != 64 or any(c not in "0123456789abcdefABCDEF" for c in self.ENCRYPTION_KEY):
            raise ValueError("Set ENCRYPTION_KEY to 32 random bytes encoded as hex")
        if self.APP_ENV == "production" and (self.SQL_ECHO or "*" in self.cors_origins_list):
            raise ValueError("Production requires SQL_ECHO=false and explicit CORS origins")
        if self.APP_MODE == "demo" and self.VM_INTEGRATIONS_SCHEDULE_ENABLED:
            raise ValueError("Demo mode cannot schedule integrations")
        return self


@lru_cache()
def get_settings() -> Settings:
    """Return a cached Settings singleton (call get_settings() everywhere)."""
    return Settings()
