"""P0 remaining items: S14 credentials, S15 SSRF, S18 disclosure, S19 retention."""
import re
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import text

from app.models.user import UserRole
from tests.factories import (auth_headers, make_finding, make_script, make_tenant, make_upload,
                             make_user, token_for)

BACKEND = Path(__file__).resolve().parents[2]


# ── S14 hard-coded credentials ────────────────────────────────────────────
def test_no_credentials_in_backend_source():
    pat = re.compile(r"""(password\s*=\s*["'][^"'<*]{3,}["']|://[A-Za-z0-9_]+:[^@\s/<*'"]{3,}@)""")
    allowed = {"changeme", "user:pass"}            # documented placeholders
    hits = []
    for f in list((BACKEND / "app").rglob("*.py")) + list(BACKEND.glob("*.py")) + \
            list((BACKEND / "scripts").glob("*.py")) + [BACKEND / "alembic.ini"]:
        for n, line in enumerate(f.read_text(errors="ignore").splitlines(), 1):
            m = pat.search(line)
            if m and not any(a in m.group(0) for a in allowed):
                hits.append(f"{f.relative_to(BACKEND)}:{n}")
    assert hits == []


def test_threatintel_lookup_off_without_url(monkeypatch):
    from app.api import intel
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "THREATINTEL_DB_URL", "")
    assert intel._threatintel_slug("abc") is None


def test_threatintel_lookup_uses_env_url_read_only(monkeypatch):
    import os

    import psycopg2

    from app.api import intel
    from app.config import get_settings

    url = os.environ["TEST_DATABASE_URL"].replace("vulnops_test", "vulnops_migtest")
    dsn = "dbname=vulnops_migtest host=/run/example-test"
    conn = psycopg2.connect(dsn)
    conn.autocommit = True
    with conn.cursor() as c:
        c.execute("DROP TABLE IF EXISTS articles; CREATE TABLE articles (id text, slug text);"
                  "INSERT INTO articles VALUES ('a1', 'synthetic-slug')")
    try:
        monkeypatch.setattr(get_settings(), "THREATINTEL_DB_URL", url)
        assert intel._threatintel_slug("a1") == "synthetic-slug"
        assert intel._threatintel_slug("missing") is None
        monkeypatch.setattr(get_settings(), "THREATINTEL_DB_URL",
                            "postgresql://nobody@/no_such_db?host=/run/example-test")
        assert intel._threatintel_slug("a1") is None          # failure -> no link, no crash
    finally:
        with conn.cursor() as c:
            c.execute("DROP TABLE IF EXISTS articles")
        conn.close()


# ── S15 SSRF ──────────────────────────────────────────────────────────────
from app.services.security import safe_url  # noqa: E402

DNS = {
    "public.example": "93.184.216.34",
    "other.example": "93.184.216.35",
    "meta.example": "169.254.169.254",
    "loop.example": "127.0.0.1",
    "private.example": "10.1.2.3",
    "cgnat.example": "100.64.0.9",
    "v6loop.example": "::1",
    "mapped.example": "::ffff:127.0.0.1",
    "ula.example": "fd00::1",
}


@pytest.fixture
def fake_net(monkeypatch):
    def getaddrinfo(host, port, *a, **k):
        if host not in DNS:
            raise socket.gaierror("nx")
        fam = socket.AF_INET6 if ":" in DNS[host] else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (DNS[host], port))]

    monkeypatch.setattr(safe_url.socket, "getaddrinfo", getaddrinfo)
    calls, routes = [], {}

    class Resp:
        def __init__(self, status, headers, body=b""):
            self.status, self.headers, self._body = status, headers, body

        def stream(self, n):
            for i in range(0, len(self._body), n):
                yield self._body[i:i + n]

        def release_conn(self):
            pass

    def _open(scheme, host, port, ip, path, timeout):
        calls.append((scheme, host, port, ip, path))
        status, headers, body = routes.get((host, path), (200, {"Content-Type": "text/html"}, b"ok"))
        return Resp(status, headers, body)

    monkeypatch.setattr(safe_url, "_open", _open)
    return calls, routes


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "gopher://public.example/", "ftp://public.example/x",
    "http://public.example:8080/", "http://user:pw@public.example/", "http://meta.example/latest/meta-data",
    "http://loop.example/", "http://private.example/", "http://cgnat.example/", "http://v6loop.example/",
    "http://mapped.example/", "http://ula.example/", "http://127.0.0.1/", "http://[::1]/",
    "http://169.254.169.254/", "http://0.0.0.0/", "http://2130706433/", "http://nx.example/", "",
])
def test_unsafe_urls_rejected(fake_net, url):
    with pytest.raises(safe_url.UnsafeURL):
        safe_url.fetch(url)
    assert fake_net[0] == []                       # never connected


def test_connects_to_validated_ip_with_host_header(fake_net):
    calls, _ = fake_net
    r = safe_url.fetch("https://public.example/advisory?id=1")
    assert r.text == "ok"
    assert calls == [("https", "public.example", 443, "93.184.216.34", "/advisory?id=1")]


def test_redirect_to_metadata_rejected(fake_net):
    calls, routes = fake_net
    routes[("public.example", "/r")] = (302, {"Location": "http://meta.example/latest/"}, b"")
    with pytest.raises(safe_url.UnsafeURL):
        safe_url.fetch("http://public.example/r")
    assert len(calls) == 1


def test_redirect_chain_limited_and_revalidated(fake_net):
    calls, routes = fake_net
    routes[("public.example", "/a")] = (301, {"Location": "http://other.example/b"}, b"")
    routes[("other.example", "/b")] = (200, {"Content-Type": "text/html"}, b"final")
    assert safe_url.fetch("http://public.example/a").text == "final"
    assert [c[3] for c in calls] == ["93.184.216.34", "93.184.216.35"]
    routes[("public.example", "/loop")] = (302, {"Location": "/loop"}, b"")
    with pytest.raises(safe_url.UnsafeURL, match="redirects"):
        safe_url.fetch("http://public.example/loop")


def test_size_cap_and_content_type(fake_net):
    _, routes = fake_net
    routes[("public.example", "/big")] = (200, {"Content-Type": "text/html"}, b"x" * 5000)
    r = safe_url.fetch("http://public.example/big", max_bytes=1000)
    assert r.truncated and len(r.text) == 1000
    routes[("public.example", "/bin")] = (200, {"Content-Type": "application/octet-stream"}, b"x")
    with pytest.raises(safe_url.UnsafeURL, match="content type"):
        safe_url.fetch("http://public.example/bin")


def test_crawler_uses_safe_fetch_and_stores_generic_error(fake_net):
    from app.services.intel_crawler import crawl_source_url

    out = crawl_source_url("http://meta.example/latest/meta-data")
    assert out == {"fetch_error": "source URL not fetched: host resolves to a non-public address"}


def test_timeouts_are_bounded():
    assert safe_url.CONNECT_TIMEOUT <= 5 and safe_url.READ_TIMEOUT <= 15 and safe_url.TOTAL_DEADLINE <= 30


# ── S18 information disclosure ────────────────────────────────────────────
def test_system_metrics_superadmin_only(client, db):
    t = make_tenant(db, "alpha")
    for role, expected in ((UserRole.TENANT_USER, 403), (UserRole.TENANT_ADMIN, 403),
                           (UserRole.SUPERADMIN, 200)):
        u = make_user(db, t, role)
        assert client.get("/api/system/metrics", headers=auth_headers(token_for(client, u))).status_code == expected


@pytest.mark.parametrize("name", ['evil".csv', "a\r\nSet-Cookie: x=1.csv", "naïve résumé.csv", "../../x.csv"])
def test_content_disposition_is_safe(name):
    from app.services.security.http_headers import content_disposition

    v = content_disposition(name)
    assert "\r" not in v and "\n" not in v
    fallback = re.search(r'filename="([^"]*)"', v).group(1)
    assert re.fullmatch(r"[A-Za-z0-9._-]+", fallback)
    assert "filename*=UTF-8''" in v


def test_script_download_with_hostile_name_has_safe_header(client, db):
    t = make_tenant(db, "alpha")
    admin = make_user(db, t, UserRole.TENANT_ADMIN)
    f = make_finding(db, t, make_upload(db, t), plugin_id="5150")
    f.plugin_name = 'x"\r\nSet-Cookie: pwn=1'
    db.commit()
    s = make_script(db, t, f)
    r = client.get(f"/api/scripts/{s.id}/download", headers=auth_headers(token_for(client, admin)))
    assert r.status_code == 200
    assert "set-cookie" not in {k.lower() for k in r.headers.keys()}


def test_job_failure_error_is_generic():
    from app.services.security.errors import logged_error

    msg = logged_error("Script generation failed", RuntimeError("anthropic key sk-ant-xyz invalid at /var/www"))
    assert msg.startswith("Script generation failed (error id: ") and "sk-ant" not in msg


def test_csv_task_failure_message_is_generic(db, monkeypatch, tmp_path):
    from app.models.upload import ScanUpload
    from app.tasks import csv_tasks

    t = make_tenant(db, "alpha")
    up = make_upload(db, t)

    def boom(*a, **k):
        raise RuntimeError("psycopg2 connection to /var/run/secret failed")

    monkeypatch.setattr(csv_tasks, "parse_csv_to_findings", boom, raising=False)
    for name in dir(csv_tasks):
        if name.startswith("parse_") and name != "parse_upload_task" and callable(getattr(csv_tasks, name)):
            monkeypatch.setattr(csv_tasks, name, boom)
    p = tmp_path / "x.csv"
    p.write_text("a,b\n")
    with pytest.raises(Exception):
        csv_tasks.parse_upload_task.run(up.id, t.id, str(p))
    db.expire_all()
    msg = db.get(ScanUpload, up.id).error_message
    assert msg.startswith("Upload processing failed (error id: ") and "/var/run" not in msg


# ── S19 retention ─────────────────────────────────────────────────────────
@pytest.fixture
def retention(monkeypatch, tmp_path, db):
    from app.tasks import retention_tasks

    d = tmp_path / "uploads"
    d.mkdir()
    monkeypatch.setattr(retention_tasks, "UPLOAD_DIR", d)
    t = make_tenant(db, "alpha")
    t.csv_retention_days = 30
    db.commit()
    return retention_tasks, d, t


def _age(db, table, row_id, column, days):
    db.execute(text(f"UPDATE {table} SET {column} = now() - make_interval(days => :d) WHERE id = :id"),
               {"d": days, "id": row_id})
    db.commit()


def test_purge_removes_stale_files_only_and_keeps_rows(db, retention):
    rt, d, t = retention
    stale, fresh = make_upload(db, t), make_upload(db, t)
    for u in (stale, fresh):
        (d / f"{u.id}__{u.original_filename}").write_text("client data")
    _age(db, "scan_uploads", stale.id, "created_at", 40)
    f = make_finding(db, t, stale)
    assert rt.purge_expired_csv_files.run()["purged"] == 1
    assert not (d / f"{stale.id}__{stale.original_filename}").exists()
    assert (d / f"{fresh.id}__{fresh.original_filename}").exists()
    db.expire_all()
    from app.models.upload import ScanUpload
    from app.models.vulnerability import VulnerabilityFinding

    assert db.get(ScanUpload, stale.id).file_purged_at is not None
    assert db.get(VulnerabilityFinding, f.id) is not None          # data preserved


def test_purge_removes_leftover_files_of_purged_or_deleted_uploads(db, retention):
    rt, d, t = retention
    purged, deleted = make_upload(db, t), make_upload(db, t)
    purged.file_purged_at = datetime.now(timezone.utc)
    deleted.deleted_at = datetime.now(timezone.utc)
    db.commit()
    for u in (purged, deleted):
        (d / f"{u.id}__{u.original_filename}").write_text("client data")
    assert rt.purge_expired_csv_files.run()["leftover_files_removed"] == 2
    assert list(d.iterdir()) == []


def test_purge_ignores_path_traversal_in_filenames(db, retention, tmp_path):
    rt, d, t = retention
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    u = make_upload(db, t)
    u.original_filename = "../victim.txt"
    u.storage_path = "../victim.txt"
    db.commit()
    _age(db, "scan_uploads", u.id, "created_at", 40)
    rt.purge_expired_csv_files.run()
    assert victim.exists()


def test_hard_delete_removes_only_soft_deleted_data(db, retention):
    rt, d, t = retention
    from app.models.script import GeneratedScript
    from app.models.upload import ScanUpload
    from app.models.vulnerability import VulnerabilityFinding

    gone = make_upload(db, t)
    gf = make_finding(db, t, gone, plugin_id="1")
    gs = make_script(db, t, gf)
    now = datetime.now(timezone.utc)
    gone.deleted_at, gf.deleted_at, gs.deleted_at = now, now, now
    keep = make_upload(db, t)                         # soft-deleted but still owns a live finding
    kf_live = make_finding(db, t, keep, plugin_id="2")
    keep.deleted_at = now
    recent = make_upload(db, t)                       # soft-deleted, inside grace period
    recent.deleted_at = now
    db.commit()
    for u in (gone, keep):
        _age(db, "scan_uploads", u.id, "deleted_at", 20)
    ids = {k: v.id for k, v in dict(gone=gone, gf=gf, gs=gs, keep=keep, kf=kf_live, recent=recent).items()}
    res = rt.hard_delete_expired_soft_deletes.run()
    assert res == {"hard_deleted": 1, "kept_with_live_findings": 1}
    db.expunge_all()
    assert db.get(ScanUpload, ids["gone"]) is None
    assert db.get(VulnerabilityFinding, ids["gf"]) is None and db.get(GeneratedScript, ids["gs"]) is None
    assert db.get(ScanUpload, ids["keep"]) is not None
    live = db.get(VulnerabilityFinding, ids["kf"])
    assert live is not None and live.deleted_at is None
    assert db.get(ScanUpload, ids["recent"]) is not None


def test_file_audit_script_classifies_and_only_removes_dead_files(db, retention, monkeypatch, capsys):
    rt, d, t = retention
    import importlib.util

    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "UPLOAD_DIR", str(d))
    active = make_upload(db, t)
    purged = make_upload(db, t)
    purged.file_purged_at = datetime.now(timezone.utc)
    db.commit()
    (d / f"{active.id}__a.csv").write_text("x")
    (d / f"{purged.id}__b.csv").write_text("x")
    (d / "00000000-0000-0000-0000-00000000dead__c.csv").write_text("x")
    spec = importlib.util.spec_from_file_location("audit", BACKEND / "scripts" / "p0_retention_file_audit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.main(apply=False)
    assert "active=1, orphan=1, purged=1" in capsys.readouterr().out
    assert len(list(d.iterdir())) == 3
    mod.main(apply=True)
    assert [p.name for p in d.iterdir()] == [f"{active.id}__a.csv"]


# ── S20 remainder: app Redis client from settings ─────────────────────────
def test_app_redis_client_uses_settings(monkeypatch):
    from app.config import get_settings
    from app.services import redis_client

    redis_client.get_redis.cache_clear()
    try:
        assert redis_client.get_redis().connection_pool.connection_kwargs["path"].startswith(
            str(__import__("pathlib").Path(__import__("os").environ["VULNOPS_TEST_ROOT"]) / "run"))
        monkeypatch.setattr(get_settings(), "CELERY_BROKER_URL", "redis://localhost:6379/1")
        redis_client.get_redis.cache_clear()
        kw = redis_client.get_redis().connection_pool.connection_kwargs
        assert (kw["host"], kw["port"], kw["db"]) == ("localhost", 6379, 1)   # production default
    finally:
        redis_client.get_redis.cache_clear()
