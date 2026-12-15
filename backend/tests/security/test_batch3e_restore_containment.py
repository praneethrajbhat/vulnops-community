"""P0 batch 3e: unsafe database restoration (S16), containment only."""
import io
import subprocess
import tarfile

import pytest
from sqlalchemy import text

from app.models.user import UserRole
from tests.factories import auth_headers, make_tenant, make_user, token_for


@pytest.fixture
def superadmin(db):
    return make_user(db, make_tenant(db, "alpha"), UserRole.SUPERADMIN)


def _restore(client, user):
    return client.post("/api/settings/backup/restore-db",
                       headers=auth_headers(token_for(client, user)),
                       files={"file": ("x.sql.gz", b"\x1f\x8b fake", "application/gzip")})


def test_restore_disabled_by_default_and_never_runs_psql(client, db, superadmin, monkeypatch):
    from app.config import get_settings

    assert get_settings().ALLOW_DB_RESTORE is False
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(
        AssertionError("subprocess must not run")))
    r = _restore(client, superadmin)
    assert r.status_code == 403 and "disabled" in r.json()["detail"]
    assert calls == []
    n = db.execute(text("select count(*) from user_audit_logs where action='db_restore_blocked'")).scalar()
    assert n == 1


def test_restore_requires_superadmin(client, db):
    admin = make_user(db, make_tenant(db, "beta"), UserRole.TENANT_ADMIN)
    assert _restore(client, admin).status_code == 403


def test_app_backup_excludes_env(client, superadmin, tmp_path, monkeypatch):
    from app.api import settings as settings_api
    from app.config import get_settings

    root = tmp_path / "approot"
    (root / "backend" / "app" / "prompts").mkdir(parents=True)
    (root / "uploads").mkdir()
    (root / "backend" / "app" / "main.py").write_text("print('x')")
    (root / "backend" / ".env").write_text("JWT_SECRET=synthetic-should-not-leak")
    (root / "backend" / "app" / ".env.local").write_text("X=1")
    monkeypatch.setattr(get_settings(), "APP_ROOT", str(root))
    monkeypatch.setattr(settings_api, "BACKUP_DIR", str(tmp_path))
    r = client.get("/api/settings/backup/app", headers=auth_headers(token_for(client, superadmin)))
    assert r.status_code == 200
    names = tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz").getnames()
    assert any(n.endswith("backend/app/main.py") for n in names)
    assert not any(n.endswith(".env") or ".env." in n for n in names), names


def test_backup_errors_are_generic(client, superadmin, monkeypatch, tmp_path):
    from app.api import settings as settings_api

    def boom(*a, **k):
        raise subprocess.CalledProcessError(2, a[0], stderr=b"secret path /var/www/x")

    monkeypatch.setattr(settings_api.subprocess, "run", boom)
    monkeypatch.setattr(settings_api, "BACKUP_DIR", str(tmp_path))
    r = client.get("/api/settings/backup/app", headers=auth_headers(token_for(client, superadmin)))
    assert r.status_code == 500 and "/var/www" not in r.text
