"""Settings -> Organisation & Client Management: superadmin-only archive / restore /
permanent deletion with impact preview, typed confirmation, verified backup and
audit tombstones. Synthetic, disposable organisations only."""
import shutil
from pathlib import Path

import pytest

from app.config import get_settings
from app.models.admin_audit import AdminAuditLog
from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.models.vm import ClientEstate, VmFinding, VmUpload, VmUploadBatch
from app.models.vuln_tracker import TrackerEntry
from app.services import org_admin
from tests.factories import TEST_IP, TEST_PASSWORD, auth_headers, make_tenant, make_user, token_for
from tests.vm.test_vm_api import W2, base_rows, weekly

API = "/api/platform/organisations"


@pytest.fixture
def sa(db, client, org, monkeypatch, tmp_path):
    """A superadmin in its own platform organisation; backups go to a temp dir (stubbed
    unless a test asks for the real pg_dump)."""
    platform = make_tenant(db, "platform")
    u = make_user(db, platform, UserRole.SUPERADMIN, full_name="Sam Super")
    monkeypatch.setattr(org_admin, "create_verified_backup",
                        lambda db: {"path": str(tmp_path / "stub.dump"), "tables": 1, "bytes": 1})
    return {"user": u, "platform": platform, "h": auth_headers(token_for(client, u))}


def sel(tenants=(), estates=()):
    return {"tenant_ids": list(tenants), "estates": [{"id": e, "tenant_id": t} for e, t in estates]}


def preview(client, h, body):
    r = client.post(f"{API}/preview", headers=h, json=body)
    assert r.status_code == 200, r.text
    return r.json()


def do_delete(client, h, body, text=None, **extra):
    p = preview(client, h, {**body, **extra})
    return p, client.post(f"{API}/delete", headers=h, json={**body, **extra, "token": p["token"],
                                                             "confirm_text": text or p["confirm_text"]})


def seed_data(client, org):
    """One weekly upload for CORP and a tracker item."""
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    client.post("/api/vm/fixflow", headers=h, json={"action": "track", "estate_ids": [corp], "host_type": "D",
                                                     "plugin_id": "100004"})


def test_only_superadmins_reach_any_route(client, org, sa):
    for who in ("admin", "eng", "other"):
        h = org["h"][who]
        assert client.get(API, headers=h).status_code == 403
        assert client.post(f"{API}/preview", headers=h, json=sel([org["other"].id])).status_code == 403
        assert client.post(f"{API}/archive", headers=h, json=sel([org["other"].id])).status_code == 403
        r = client.post(f"{API}/delete", headers=h, json={**sel([org["other"].id]), "token": "x", "confirm_text": "x"})
        assert r.status_code == 403
    assert client.get(API).status_code in (401, 403)
    listing = client.get(API, headers=sa["h"]).json()
    sph = next(o for o in listing["organisations"] if o["id"] == org["tenant"].id)
    assert sorted(e["code"] for e in sph["estates"]) == ["APPS", "CORP", "CORPX", "OPS", "RND"]
    assert listing["current_tenant_id"] == sa["platform"].id


def test_delete_one_client_estate_only(client, db, org, sa):
    seed_data(client, org)
    corp, sph = org["estates"]["CORP"], org["tenant"].id
    p = preview(client, sa["h"], sel(estates=[(corp, sph)]))
    assert p["confirm_text"] == "Field Operations" and not p["blockers"]
    c = p["counts"]
    assert c["tables"]["vm_findings"] > 0 and c["tables"]["vuln_tracker"] == 1 and c["tables"]["client_estates"] == 1
    assert c["categories"]["tracker"]["count"] >= 1 and c["categories"]["uploads"]["count"] >= 1
    before_other = db.query(VmFinding).filter(VmFinding.estate_id != corp).count()
    _, r = do_delete(client, sa["h"], sel(estates=[(corp, sph)]))
    assert r.status_code == 200, r.text
    assert r.json()["deleted"]["vm_findings"] == c["tables"]["vm_findings"]
    db.expire_all()
    assert db.get(ClientEstate, corp) is None
    assert db.query(VmFinding).filter(VmFinding.estate_id == corp).count() == 0
    assert db.query(TrackerEntry).filter(TrackerEntry.estate_id == corp).count() == 0
    assert db.query(VmFinding).filter(VmFinding.estate_id != corp).count() == before_other
    assert db.get(Tenant, sph) is not None
    assert {e.code for e in db.query(ClientEstate).filter(ClientEstate.tenant_id == sph)} == {"APPS", "OPS", "RND", "CORPX"}
    # The organisation's VM keeps working without the deleted estate.
    assert client.get("/api/vm/summary", headers=org["h"]["admin"]).status_code == 200


def test_bulk_delete_estates_needs_phrase(client, db, org, sa):
    sph = org["tenant"].id
    body = sel(estates=[(org["estates"]["OPS"], sph), (org["estates"]["RND"], sph)])
    p, r = do_delete(client, sa["h"], body, text="Research Division")
    assert p["confirm_text"] == "DELETE SELECTED" and r.status_code == 400
    assert db.query(ClientEstate).filter(ClientEstate.code.in_(["OPS", "RND"])).count() == 2
    _, r = do_delete(client, sa["h"], body)
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.query(ClientEstate).filter(ClientEstate.tenant_id == sph, ClientEstate.code.in_(["OPS", "RND"])).count() == 0
    assert db.query(ClientEstate).filter(ClientEstate.tenant_id == sph).count() == 3


def test_delete_organisation_with_its_estates_users_and_data(client, db, org, sa):
    seed_data(client, org)
    sph, other = org["tenant"].id, org["other"].id
    other_estates = db.query(ClientEstate).filter(ClientEstate.tenant_id == other).count()
    p = preview(client, sa["h"], sel([sph]))
    assert p["confirm_text"] == org["tenant"].name
    assert p["counts"]["users"] == 2 and p["counts"]["tables"]["client_estates"] == 5
    assert sorted(p["targets"]["tenants"][0]["estates"]) == ["APPS", "CORP", "CORPX", "OPS", "RND"]
    _, r = do_delete(client, sa["h"], sel([sph]))
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.get(Tenant, sph) is None
    assert db.query(ClientEstate).filter(ClientEstate.tenant_id == sph).count() == 0
    assert db.query(User).filter(User.tenant_id == sph).count() == 0
    assert db.query(VmUpload).filter(VmUpload.tenant_id == sph).count() == 0
    # untouched: the other organisation, its estate and users, and the superadmin
    assert db.get(Tenant, other) is not None
    assert db.query(ClientEstate).filter(ClientEstate.tenant_id == other).count() == other_estates
    assert client.get("/api/vm/me", headers=org["h"]["other"]).status_code == 200
    assert client.get(API, headers=sa["h"]).status_code == 200
    # deleted users' sessions stop working
    assert client.get("/api/vm/me", headers=org["h"]["admin"]).status_code == 401


def test_cross_tenant_ids_are_refused(client, db, org, sa):
    zz = db.query(ClientEstate).filter(ClientEstate.tenant_id == org["other"].id).one()
    # an estate presented under the wrong organisation
    for path in ("preview", "archive"):
        r = client.post(f"{API}/{path}", headers=sa["h"], json=sel(estates=[(zz.id, org["tenant"].id)]))
        assert r.status_code == 404
    r = client.post(f"{API}/delete", headers=sa["h"],
                    json={**sel(estates=[(zz.id, org["tenant"].id)]), "token": "1.x", "confirm_text": zz.name})
    assert r.status_code == 404
    assert client.post(f"{API}/preview", headers=sa["h"], json=sel(["no-such-org"])).status_code == 404
    # a token issued for one selection cannot delete another
    p = preview(client, sa["h"], sel(estates=[(org["estates"]["APPS"], org["tenant"].id)]))
    r = client.post(f"{API}/delete", headers=sa["h"], json={**sel(estates=[(zz.id, zz.tenant_id)]),
                                                              "token": p["token"], "confirm_text": zz.name})
    assert r.status_code == 409
    db.expire_all()
    assert db.get(ClientEstate, zz.id) is not None and db.get(ClientEstate, org["estates"]["APPS"]) is not None


def test_cancelled_or_unconfirmed_deletion_deletes_nothing(client, db, org, sa):
    sph, corp = org["tenant"].id, org["estates"]["CORP"]
    body = sel(estates=[(corp, sph)])
    preview(client, sa["h"], body)                      # stage 1 only, then cancelled: nothing happens
    assert db.get(ClientEstate, corp) is not None
    r = client.post(f"{API}/delete", headers=sa["h"], json={**body, "token": "bogus", "confirm_text": "Field Operations"})
    assert r.status_code == 409                          # no valid preview
    _, r = do_delete(client, sa["h"], body, text="field operations")   # wrong case
    assert r.status_code == 400
    db.expire_all()
    assert db.get(ClientEstate, corp) is not None
    refused = db.query(AdminAuditLog).filter(AdminAuditLog.action == "delete", AdminAuditLog.outcome == "refused").count()
    assert refused == 2


def test_backup_failure_aborts(client, db, org, sa, monkeypatch):
    def boom(db):
        raise RuntimeError("backup verification failed (0 of 38 tables)")
    monkeypatch.setattr(org_admin, "create_verified_backup", boom)
    sph = org["tenant"].id
    _, r = do_delete(client, sa["h"], sel([sph]))
    assert r.status_code == 503 and "nothing was deleted" in r.json()["detail"]
    db.expire_all()
    assert db.get(Tenant, sph) is not None and db.query(ClientEstate).filter(ClientEstate.tenant_id == sph).count() == 5
    a = db.query(AdminAuditLog).filter(AdminAuditLog.outcome == "failed").one()
    assert a.detail["reason"] == "backup failed"


def test_real_backup_is_written_and_verified(db, sa, monkeypatch, tmp_path):
    if not shutil.which("pg_dump"):
        pytest.skip("pg_dump not available")
    monkeypatch.undo()
    monkeypatch.setattr(get_settings(), "BACKUP_DIR", str(tmp_path / "b"))
    b = org_admin.create_verified_backup(db)
    p = Path(b["path"])
    assert p.exists() and p.stat().st_mode & 0o777 == 0o600 and b["tables"] > 10


def test_partial_file_cleanup_failure_is_reported(client, db, org, sa, monkeypatch, tmp_path):
    s = get_settings()
    monkeypatch.setattr(s, "NOTES_DIR", str(tmp_path / "notes"))
    from app.services import script_file_manager
    monkeypatch.setattr(script_file_manager, "SCRIPTS_DIR", tmp_path / "scripts")
    sph = org["tenant"].id
    (tmp_path / "notes" / sph).mkdir(parents=True)
    (tmp_path / "notes" / sph / "a.png").write_bytes(b"x")
    (tmp_path / "scripts" / sph / "1234").mkdir(parents=True)
    (tmp_path / "notes" / "unrelated.png").write_bytes(b"keep")
    real = org_admin.remove_path

    def flaky(p):
        if "scripts" in p:
            raise PermissionError("simulated")
        real(p)
    monkeypatch.setattr(org_admin, "remove_path", flaky)
    p, r = do_delete(client, sa["h"], sel([sph]))
    assert p["counts"]["files"] == 2
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["files_removed"] == 1 and len(j["file_errors"]) == 1 and j["file_errors"][0]["error"] == "PermissionError"
    assert not (tmp_path / "notes" / sph).exists() and (tmp_path / "scripts" / sph).exists()
    assert (tmp_path / "notes" / "unrelated.png").exists()
    db.expire_all()
    assert db.get(Tenant, sph) is None                   # database part completed
    a = db.query(AdminAuditLog).filter(AdminAuditLog.action == "delete").one()
    assert a.outcome == "ok_file_errors" and a.detail["file_errors"]


def test_audit_tombstone_records_actor_ids_and_counts(client, db, org, sa):
    sph, corp = org["tenant"].id, org["estates"]["CORP"]
    seed_data(client, org)
    _, r = do_delete(client, sa["h"], sel(estates=[(corp, sph)]))
    assert r.status_code == 200
    a = db.query(AdminAuditLog).filter(AdminAuditLog.action == "delete", AdminAuditLog.outcome == "ok").one()
    assert a.actor_id == sa["user"].id and a.actor_email == sa["user"].email and a.created_at
    assert a.targets["estates"][0] == {"id": corp, "code": "CORP", "name": "Field Operations", "tenant_id": sph,
                                       "tenant_name": org["tenant"].name}
    assert a.counts["vm_findings"] > 0 and a.detail["backup"]["tables"] == 1
    listed = client.get(f"{API}/audit", headers=sa["h"]).json()
    assert listed[0]["action"] == "delete" and "backup" not in listed[0]["detail"]


def test_archive_and_restore(client, db, org, sa):
    sph, corp = org["tenant"].id, org["estates"]["CORP"]
    r = client.post(f"{API}/archive", headers=sa["h"], json=sel(estates=[(corp, sph)]))
    assert r.status_code == 200 and r.json()["changed"]["estates"] == 1
    codes = [e["code"] for e in client.get("/api/vm/me", headers=org["h"]["admin"]).json()["estates"]]
    assert "CORP" not in codes
    # an archived organisation cannot sign in or use the API; data kept
    r = client.post(f"{API}/archive", headers=sa["h"], json=sel([org["other"].id]))
    assert r.status_code == 200
    assert client.get("/api/vm/me", headers=org["h"]["other"]).status_code == 401
    other_user = org["users"]["other"]
    assert client.post("/api/auth/login", json={"email": other_user.email, "password": TEST_PASSWORD},
                       headers={"X-Real-IP": TEST_IP}).status_code in (401, 403)
    r = client.post(f"{API}/restore", headers=sa["h"], json=sel([org["other"].id], [(corp, sph)]))
    assert r.json()["changed"] == {"tenants": 1, "estates": 1}
    assert "CORP" in [e["code"] for e in client.get("/api/vm/me", headers=org["h"]["admin"]).json()["estates"]]
    assert client.get("/api/vm/me", headers=auth_headers(token_for(client, other_user))).status_code == 200
    actions = [a.action for a in db.query(AdminAuditLog).order_by(AdminAuditLog.created_at)]
    assert actions == ["archive", "archive", "restore"]


def test_last_superadmin_and_own_organisation_are_protected(client, db, org, sa):
    plat = sa["platform"].id
    p = preview(client, sa["h"], sel([plat]))
    assert p["includes_own_organisation"] and len(p["blockers"]) == 2   # own org + last superadmin
    _, r = do_delete(client, sa["h"], sel([plat]), confirm_own_organisation=True)
    assert r.status_code == 409 and "last active superadmin" in r.json()["detail"]
    r = client.post(f"{API}/archive", headers=sa["h"], json={**sel([plat]), "confirm_own_organisation": True})
    assert r.status_code == 409
    # With a second superadmin elsewhere, the own-organisation acknowledgement is still required.
    make_user(db, org["other"], UserRole.SUPERADMIN)
    _, r = do_delete(client, sa["h"], sel([plat]))
    assert r.status_code == 409 and "your own organisation" in r.json()["detail"]
    db.expire_all()
    assert db.get(Tenant, plat) is not None


def test_active_upload_blocks_deletion(client, db, org, sa):
    sph = org["tenant"].id
    db.add(VmUploadBatch(tenant_id=sph, kind="weekly", week_ending=W2, status="saving", items=[]))
    db.commit()
    p = preview(client, sa["h"], sel(estates=[(org["estates"]["CORP"], sph)]))
    assert any("upload" in b for b in p["blockers"])
    _, r = do_delete(client, sa["h"], sel(estates=[(org["estates"]["CORP"], sph)]))
    assert r.status_code == 409
    db.expire_all()
    assert db.get(ClientEstate, org["estates"]["CORP"]) is not None
