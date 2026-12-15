"""Validate that destructive test fixtures target their own disposable cluster."""
import os
import stat
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url

ALLOWED_TEST_DATABASES = {"vulnops_test", "vulnops_migtest"}
PATH_SETTINGS = ("AUDIT_LOG_FILE", "APP_ROOT", "UPLOAD_DIR", "NOTES_DIR", "SCRIPTS_DIR",
                 "BACKUP_DIR", "BEAT_SCHEDULE_FILE", "VM_STAGING_DIR")


def test_root(env=os.environ):
    root = Path(env.get("VULNOPS_TEST_ROOT", ""))
    return root.resolve()


def sandbox_problems(env: Mapping[str, str]) -> list[str]:
    root = test_root(env)
    marker = root / "test-root"
    try:
        st = root.stat()
        valid = (bool(env.get("VULNOPS_TEST_ROOT")) and st.st_uid == os.getuid()
                 and stat.S_IMODE(st.st_mode) == 0o700 and not marker.is_symlink()
                 and marker.read_text().strip() == "VulnOps Community disposable test cluster")
    except OSError:
        valid = False
    if not valid or os.geteuid() == 0:
        return ["Use dev/test.sh as an unprivileged user with its disposable test directory"]
    return []


def database_url_problems(url: str, label="DATABASE_URL") -> list[str]:
    try:
        value = make_url(url)
    except Exception:
        return [f"{label} is invalid"]
    if (value.drivername not in ("postgresql", "postgresql+psycopg2")
            or value.database not in ALLOWED_TEST_DATABASES or value.host is not None
            or value.port is not None or value.password is not None
            or value.username != "vulnops_test"
            or dict(value.query) != {"host": str(test_root() / "run")}):
        return [f"{label} must use the disposable PostgreSQL socket and test database"]
    return []


def settings_problems(settings) -> list[str]:
    root = test_root()
    errors = database_url_problems(settings.DATABASE_URL)
    for name in ("CELERY_BROKER_URL", "CELERY_RESULT_BACKEND"):
        value = urlsplit(getattr(settings, name))
        if value.scheme != "redis+socket" or value.netloc or value.path != str(root / "run" / "redis.sock"):
            errors.append(f"{name} must use the disposable Redis socket")
    for name in PATH_SETTINGS:
        value = getattr(settings, name)
        if not value or not Path(value).resolve().is_relative_to(root):
            errors.append(f"{name} must be in the disposable test directory")
    return errors
