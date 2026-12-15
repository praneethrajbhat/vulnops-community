"""Regression tests for Security Sweep 1 (run-1) findings outside the VM module.

Each test names the Sweep 1 record it pins (C# = confirmed, N# = needs-validation lead).
Synthetic tenants and users only.
"""
import io
import struct
import threading
import time

import pytest
from PIL import Image

from app.models.user import User, UserRole
from app.models.vulnerability import VulnerabilityFinding
from tests.factories import (TEST_PASSWORD, auth_headers, login, make_finding, make_tenant, make_upload,
                             make_user, token_for)


# ── C7: animated GIF frame amplification ─────────────────────────────────
def _gif(width: int, frames: int) -> bytes:
    b = io.BytesIO()
    Image.new("P", (width, width)).save(b, format="GIF")
    data = b.getvalue()[:-1]
    for k in range(frames - 1):
        data += b"\x2C" + struct.pack("<HHHH", k % width, (k // width) % width, 1, 1) + b"\x00\x02\x02\x4C\x01\x00"
    return data + b"\x3B"


def test_c7_many_frame_gif_rejected_quickly():
    from app.services.security.image_upload import InvalidImage, validate_and_reencode
    t = time.monotonic()
    with pytest.raises(InvalidImage):
        validate_and_reencode(_gif(2000, 200))
    with pytest.raises(InvalidImage):                       # 20 frames x 4 Mpx > total budget
        validate_and_reencode(_gif(2000, 20))
    assert time.monotonic() - t < 2
    clean, ext = validate_and_reencode(_gif(100, 3))        # small animations still work
    assert ext == "gif" and clean


# ── C9 / C17: user management tenant binding and rank ────────────────────
def test_c9_tenant_admin_without_tenant_is_denied(client, db):
    t = make_tenant(db, "s1alpha")
    make_user(db, None, UserRole.SUPERADMIN)
    rogue = make_user(db, None, UserRole.TENANT_ADMIN)
    h = auth_headers(token_for(client, rogue))
    assert client.get("/api/users", headers=h).status_code == 403
    victim = make_user(db, None, UserRole.TENANT_USER)
    assert client.post(f"/api/users/{victim.id}/reset-password", headers=h).status_code == 403
    assert client.patch(f"/api/users/{victim.id}", headers=h, json={"full_name": "x"}).status_code == 403
    assert t  # tenant exists so other tests stay realistic


def test_c9_create_tenant_role_requires_organisation(client, db):
    from secrets import token_hex

    fixture_password = token_hex(16)
    sa = make_user(db, None, UserRole.SUPERADMIN)
    h = auth_headers(token_for(client, sa))
    r = client.post("/api/users", headers=h, json={"email": "nt@s1.example", "password": fixture_password,
                                                   "role": "TENANT_ADMIN"})
    assert r.status_code == 422
    r = client.post("/api/users", headers=h, json={"email": "nt2@s1.example", "password": fixture_password,
                                                   "role": "TENANT_ADMIN", "tenant_id": "no-such-tenant"})
    assert r.status_code == 422
    r = client.post("/api/users", headers=h, json={"email": "short@s1.example", "password": "short-pass1",
                                                   "role": "SUPERADMIN"})
    assert r.status_code == 422                               # 12-character minimum, as change-password


def test_c17_tenant_admin_cannot_manage_superadmins_or_peer_admins(client, db):
    t = make_tenant(db, "s1rank")
    ta = make_user(db, t, UserRole.TENANT_ADMIN)
    peer = make_user(db, t, UserRole.TENANT_ADMIN)
    sa = make_user(db, t, UserRole.SUPERADMIN)
    tu = make_user(db, t, UserRole.TENANT_USER)
    h = auth_headers(token_for(client, ta))
    for target in (peer, sa):
        assert client.patch(f"/api/users/{target.id}", headers=h, json={"is_active": False}).status_code == 403
        assert client.patch(f"/api/users/{target.id}", headers=h, json={"full_name": "x"}).status_code == 403
    assert client.get(f"/api/users/{sa.id}", headers=h).status_code == 403
    assert client.get(f"/api/users/{sa.id}/audit-logs", headers=h).status_code == 403
    assert sa.id not in {u["id"] for u in client.get("/api/users", headers=h).json()}
    assert client.patch(f"/api/users/{tu.id}", headers=h, json={"full_name": "Renamed"}).status_code == 200
    assert client.patch(f"/api/users/{ta.id}", headers=h, json={"full_name": "Me"}).status_code == 200
    assert client.patch(f"/api/users/{ta.id}", headers=h, json={"permissions": []}).status_code == 403
    db.expire_all()
    assert db.get(User, peer.id).is_active and db.get(User, sa.id).is_active


# ── C10: legacy sanitised CSV neutralises formulas ───────────────────────
def test_c10_legacy_csv_download_neutralises_formulas(client, db):
    t = make_tenant(db, "s1csv")
    admin = make_user(db, t, UserRole.TENANT_ADMIN)
    up = make_upload(db, t, admin)
    f = make_finding(db, t, up, solution="+1+1", plugin_output="＠SUM(1)")
    f.plugin_name = '=HYPERLINK("http://198.51.100.7/","x")'
    db.commit()
    r = client.get(f"/api/uploads/{up.id}/download", headers=auth_headers(token_for(client, admin)))
    assert r.status_code == 200
    body = r.text
    assert "'=HYPERLINK" in body and "'+1+1" in body and "'＠SUM(1)" in body
    assert ',=HYPERLINK' not in body and ',"=HYPERLINK' not in body


# ── C14: notes display signs only the caller's own images ────────────────
def test_c14_notes_display_does_not_sign_other_tenants_paths():
    from app.api.vulnerabilities import _notes_for_display
    own, other = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    name = "0" * 32 + ".png"
    html = (f'<p><img src="/api/notes/images/{own}/{name}"></p>'
            f'<p>src="/api/notes/images/{other}/{name}"</p>')
    out = _notes_for_display(html, own)
    assert f"/api/notes/images/{own}/{name}?" in out           # own image signed
    assert f"/api/notes/images/{other}/{name}?" not in out     # other tenant's path never signed


# ── C18: lockout cannot be bypassed by concurrent guesses ────────────────
def test_c18_serial_lockout_still_works(client, db):
    t = make_tenant(db, "s1lock")
    u = make_user(db, t)
    codes = [login(client, u.email, password=f"bad-{i}").status_code for i in range(3)]
    assert codes == [401, 401, 403]
    r = login(client, u.email)                                 # correct password while locked
    assert r.status_code == 200 and r.json().get("token") == "loading"


def test_c18_concurrent_wrong_passwords_evaluate_at_most_three(client, db):
    t = make_tenant(db, "s1race")
    u = make_user(db, t)
    n, ev, res = 12, threading.Event(), [None] * 12

    def go(i):
        ev.wait()
        res[i] = login(client, u.email, password=f"wrong-{i}")

    ths = [threading.Thread(target=go, args=(i,)) for i in range(n)]
    for th in ths:
        th.start()
    ev.set()
    for th in ths:
        th.join()
    evaluated = [r for r in res if r.status_code in (401, 403)]
    locked = [r for r in res if r.status_code == 200 and r.json().get("token") == "loading"]
    assert len(evaluated) <= 3 and len(evaluated) + len(locked) == n
    db.expire_all()
    assert db.get(User, u.id).locked_until is not None
    assert login(client, u.email).json().get("token") == "loading"     # still locked for the right password


def test_c18_success_resets_counter(client, db):
    t = make_tenant(db, "s1reset")
    u = make_user(db, t)
    assert login(client, u.email, password="bad-1").status_code == 401
    assert login(client, u.email, password="bad-2").status_code == 401
    assert "access_token" in login(client, u.email).json()
    db.expire_all()
    assert db.get(User, u.id).failed_login_count == 0
    assert login(client, u.email, password="bad-3").status_code == 401   # fresh window, not locked


# ── C6 / N3: alternative-solution tasks ──────────────────────────────────
def test_c6_dispatcher_never_schedules_long_etas(monkeypatch):
    from app.tasks import alt_solution_tasks as A
    sent, resched = [], []
    monkeypatch.setattr(A.generate_alt_solution_task, "apply_async",
                        lambda args=None, countdown=None, **k: sent.append((args, countdown)))
    monkeypatch.setattr(A.dispatch_alt_solutions_for_upload, "apply_async",
                        lambda args=None, countdown=None, **k: resched.append((args, countdown)))
    A.dispatch_alt_solutions_for_upload([f"f{i}" for i in range(23)], "t1")
    assert len(sent) == A.BATCH_SIZE and all(c is None for _, c in sent)
    assert len(resched) == 1 and resched[0][1] == A.BATCH_DELAY_SECONDS and len(resched[0][0][0]) == 18


def test_c6_duplicate_delivery_does_not_regenerate(db):
    from app.tasks import alt_solution_tasks as A
    t = make_tenant(db, "s1alt")
    f = make_finding(db, t, make_upload(db, t))
    db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == f.id).update(
        {"alt_solution_status": "completed", "alternative_solution": "kept"})
    db.commit()
    A.generate_alt_solution_task(f.id, t.id)          # returns before any AI call or key lookup
    db.expire_all()
    g = db.get(VulnerabilityFinding, f.id)
    assert g.alt_solution_status == "completed" and g.alternative_solution == "kept"


def test_n3_no_platform_ai_key_fallback(db, monkeypatch):
    from app.tasks.alt_solution_tasks import _get_ai_key
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-synthetic-platform-key")
    t = make_tenant(db, "s1key")
    with pytest.raises(RuntimeError):
        _get_ai_key(db, t.id)


# ── N1 / N2: geo lookup bounds and X-Real-IP validation ──────────────────
def test_n1_geo_lookup_skips_non_public_and_invalid(monkeypatch):
    from app.services import audit_service
    calls = []
    import httpx
    monkeypatch.setattr(httpx, "get", lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(RuntimeError()))
    assert audit_service._lookup_geo("10.1.2.3") == (None, None)
    assert audit_service._lookup_geo("not-an-ip/../x") == (None, None)
    assert audit_service._lookup_geo("127.0.0.1") == (None, None)
    assert calls == []


def test_n2_invalid_x_real_ip_falls_back_to_peer():
    from starlette.requests import Request
    from app.services.security.client_ip import client_ip

    def req(val):
        return Request({"type": "http", "client": ("127.0.0.1", 5000),
                        "headers": [(b"x-real-ip", val.encode())]})
    assert client_ip(req("203.0.113.9")) == "203.0.113.9"
    assert client_ip(req("203.0.113.9<script>")) == "127.0.0.1"


# ── N5: one MITRE mapping run in flight per organisation ─────────────────
def test_n5_map_vulns_is_deduplicated(client, db):
    from app.celery_app import celery
    t = make_tenant(db, "s1map")
    admin = make_user(db, t, UserRole.TENANT_ADMIN)
    celery.backend.client.delete(f"vulnops:inflight:map-vulns:{t.id}")
    h = auth_headers(token_for(client, admin))
    assert client.post("/api/attack-paths/map-vulns", headers=h).status_code == 200
    assert client.post("/api/attack-paths/map-vulns", headers=h).status_code == 409
    celery.backend.client.delete(f"vulnops:inflight:map-vulns:{t.id}")


# ── hardening: intel source_url scheme ───────────────────────────────────
def test_intel_source_url_must_be_http():
    from app.api.intel import IngestPayload
    p = IngestPayload(threatintel_article_id="a1", title="t", source_url="javascript:alert(1)")
    assert p.source_url is None
    assert IngestPayload(threatintel_article_id="a2", title="t",
                         source_url="https://example.com/a").source_url == "https://example.com/a"
