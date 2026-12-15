"""P0 batch 3a: cross-tenant authorization (S01, S02, S03, S04, S21)."""
import pytest

from app.models.user import UserRole
from tests.factories import (auth_headers, make_feedback, make_finding, make_label, make_script,
                             make_tenant, make_tracker_entry, make_upload, make_user, token_for)


@pytest.fixture
def two_tenants(db):
    alpha, beta = make_tenant(db, "alpha"), make_tenant(db, "beta")
    return {
        "alpha": alpha, "beta": beta,
        "a_admin": make_user(db, alpha, UserRole.TENANT_ADMIN),
        "a_super": make_user(db, alpha, UserRole.SUPERADMIN),
        "a_user": make_user(db, alpha, UserRole.TENANT_USER, full_name="Alice Engineer"),
        "a_user2": make_user(db, alpha, UserRole.TENANT_USER, full_name="Bob Engineer"),
        "b_admin": make_user(db, beta, UserRole.TENANT_ADMIN),
        "b_super": make_user(db, beta, UserRole.SUPERADMIN),
    }


@pytest.fixture
def alpha_script(db, two_tenants):
    t = two_tenants["alpha"]
    finding = make_finding(db, t, make_upload(db, t))
    script = make_script(db, t, finding)
    corp = make_feedback(db, script, user=two_tenants["a_admin"])
    return finding, script, corp


# ── S01 feedback disclosure ───────────────────────────────────────────────
def test_finding_feedback_cross_tenant_is_404(client, two_tenants, alpha_script):
    finding, _, _ = alpha_script
    tb = token_for(client, two_tenants["b_admin"])
    ta = token_for(client, two_tenants["a_admin"])
    assert client.get(f"/api/scripts/finding/{finding.id}/feedback", headers=auth_headers(tb)).status_code == 404
    r = client.get(f"/api/scripts/finding/{finding.id}/feedback", headers=auth_headers(ta))
    assert r.status_code == 200 and len(r.json()) == 1


@pytest.mark.parametrize("who", ["b_admin", "b_super"])
def test_script_feedback_cross_tenant_is_404_even_for_other_superadmin(client, two_tenants,
                                                                       alpha_script, who):
    _, script, corp = alpha_script
    tok = token_for(client, two_tenants[who])
    h = auth_headers(tok)
    assert client.get(f"/api/scripts/{script.id}/feedback", headers=h).status_code == 404
    assert client.post(f"/api/scripts/{script.id}/feedback", headers=h,
                       json={"feedback_text": "x"}).status_code == 404
    assert client.patch(f"/api/scripts/feedback/{corp.id}", headers=h,
                        json={"feedback_text": "x"}).status_code == 404


def test_feedback_patch_scoped_by_finding_after_regeneration(client, db, two_tenants, alpha_script):
    _, script, corp = alpha_script
    corp.script_id = None          # regeneration sets script_id NULL
    db.commit()
    assert client.patch(f"/api/scripts/feedback/{corp.id}",
                        headers=auth_headers(token_for(client, two_tenants["b_admin"])),
                        json={"feedback_text": "x"}).status_code == 404
    assert client.patch(f"/api/scripts/feedback/{corp.id}",
                        headers=auth_headers(token_for(client, two_tenants["a_admin"])),
                        json={"feedback_text": "edited"}).status_code == 200


def test_generate_rejects_foreign_feedback_script(client, db, two_tenants, alpha_script):
    b = two_tenants["beta"]
    b_finding = make_finding(db, b, make_upload(db, b), plugin_id="200002")
    _, a_script, _ = alpha_script
    r = client.post(f"/api/scripts/generate/{b_finding.id}?feedback_script_id={a_script.id}",
                    headers=auth_headers(token_for(client, two_tenants["b_admin"])))
    assert r.status_code == 404


def test_feedback_context_is_tenant_scoped(db, two_tenants, alpha_script):
    from app.services.script_generator import _build_feedback_context

    _, script, _ = alpha_script
    assert _build_feedback_context(db, script.id, two_tenants["beta"].id) == ""
    assert "synthetic Intune error" in _build_feedback_context(db, script.id, two_tenants["alpha"].id)


# ── S02 job authorization, S21 intel generation RBAC ─────────────────────
@pytest.mark.parametrize("path,kind", [("/api/scripts/jobs/", "scripts"),
                                       ("/api/intel/jobs/", "intel_scripts")])
def test_job_polling_requires_auth_and_same_tenant(client, two_tenants, path, kind):
    from app.services.security import job_ownership

    job_ownership.record("job-alpha-1", two_tenants["alpha"].id, two_tenants["a_admin"].id, kind)
    assert client.get(path + "job-alpha-1").status_code in (401, 403)
    assert client.get(path + "job-alpha-1",
                      headers=auth_headers(token_for(client, two_tenants["b_admin"]))).status_code == 404
    assert client.get(path + "no-such-job",
                      headers=auth_headers(token_for(client, two_tenants["a_admin"]))).status_code == 404
    r = client.get(path + "job-alpha-1", headers=auth_headers(token_for(client, two_tenants["a_admin"])))
    assert r.status_code == 200 and r.json()["status"] == "pending"


def test_job_kind_is_not_interchangeable(client, two_tenants):
    from app.services.security import job_ownership

    job_ownership.record("job-alpha-2", two_tenants["alpha"].id, two_tenants["a_admin"].id, "scripts")
    assert client.get("/api/intel/jobs/job-alpha-2",
                      headers=auth_headers(token_for(client, two_tenants["a_admin"]))).status_code == 404


def test_intel_generate_requires_admin(client, two_tenants):
    r = client.post("/api/intel/does-not-matter/generate",
                    headers=auth_headers(token_for(client, two_tenants["a_user"])))
    assert r.status_code == 403


# ── S03 tracker authorization ─────────────────────────────────────────────
def test_tracker_foreign_label_rejected(client, db, two_tenants):
    b_label = make_label(db, two_tenants["beta"], "CORP")
    h = auth_headers(token_for(client, two_tenants["a_admin"]))
    assert client.post("/api/tracker", headers=h,
                       json={"plugin_name": "x", "tracker_tenant_id": b_label.id}).status_code == 404
    assert client.post("/api/tracker/bulk", headers=h,
                       json={"entries": [{"plugin_name": "x", "tracker_tenant_id": b_label.id}]}).status_code == 404
    e = make_tracker_entry(db, two_tenants["alpha"])
    assert client.patch(f"/api/tracker/{e.id}", headers=h,
                        json={"tracker_tenant_id": b_label.id}).status_code == 404


def test_tenant_user_sees_only_assigned_entries(client, db, two_tenants):
    a = two_tenants["alpha"]
    mine = make_tracker_entry(db, a, assignee=two_tenants["a_user"], plugin_id="1")
    other = make_tracker_entry(db, a, assignee=two_tenants["a_user2"], plugin_id="2")
    make_tracker_entry(db, a, plugin_id="3")  # unassigned
    h = auth_headers(token_for(client, two_tenants["a_user"]))
    r = client.get("/api/tracker", headers=h)
    assert r.status_code == 200 and [i["id"] for i in r.json()["items"]] == [mine.id]
    assert client.get("/api/tracker/stats", headers=h).json()["total"] == 1
    assert client.get(f"/api/tracker/{other.id}", headers=h).status_code == 404
    assert client.patch(f"/api/tracker/{other.id}", headers=h, json={"status": "Blocked"}).status_code == 404
    assert client.patch(f"/api/tracker/{mine.id}", headers=h, json={"status": "Blocked"}).status_code == 200


def test_tenant_user_cannot_reassign(client, db, two_tenants):
    e = make_tracker_entry(db, two_tenants["alpha"], assignee=two_tenants["a_user"])
    h = auth_headers(token_for(client, two_tenants["a_user"]))
    r = client.patch(f"/api/tracker/{e.id}", headers=h,
                     json={"assigned_user_id": two_tenants["a_user2"].id})
    assert r.status_code == 403


def test_read_all_and_write_all_permissions(client, db, two_tenants):
    a = two_tenants["alpha"]
    other = make_tracker_entry(db, a, assignee=two_tenants["a_user2"])
    user = two_tenants["a_user"]
    user.permissions = ["tracker.read_all"]
    db.commit()
    h = auth_headers(token_for(client, user))
    assert client.get(f"/api/tracker/{other.id}", headers=h).status_code == 200
    assert client.patch(f"/api/tracker/{other.id}", headers=h, json={"status": "Blocked"}).status_code == 403
    user.permissions = ["tracker.read_all", "tracker.write_all"]
    db.commit()
    assert client.patch(f"/api/tracker/{other.id}", headers=h, json={"status": "Blocked"}).status_code == 200


def test_admin_sees_all_and_assigns_within_tenant_only(client, db, two_tenants):
    a = two_tenants["alpha"]
    make_tracker_entry(db, a, assignee=two_tenants["a_user"], plugin_id="1")
    e = make_tracker_entry(db, a, plugin_id="2")
    h = auth_headers(token_for(client, two_tenants["a_admin"]))
    assert client.get("/api/tracker", headers=h).json()["total"] == 2
    r = client.patch(f"/api/tracker/{e.id}", headers=h, json={"assigned_to": "bob engineer"})
    assert r.status_code == 200 and r.json()["assigned_user_id"] == two_tenants["a_user2"].id
    foreign = make_user(db, two_tenants["beta"], UserRole.TENANT_USER)
    assert client.patch(f"/api/tracker/{e.id}", headers=h,
                        json={"assigned_user_id": foreign.id}).status_code == 422


def test_tracker_cross_tenant_entry_is_404(client, db, two_tenants):
    e = make_tracker_entry(db, two_tenants["alpha"])
    h = auth_headers(token_for(client, two_tenants["b_admin"]))
    assert client.get(f"/api/tracker/{e.id}", headers=h).status_code == 404
    assert client.patch(f"/api/tracker/{e.id}", headers=h, json={"status": "Blocked"}).status_code == 404
    assert client.delete(f"/api/tracker/{e.id}", headers=h).status_code == 404


def test_permissions_grant_validation(client, two_tenants):
    h = auth_headers(token_for(client, two_tenants["a_admin"]))
    uid = two_tenants["a_user"].id
    assert client.patch(f"/api/users/{uid}", headers=h, json={"permissions": ["root"]}).status_code == 422
    r = client.patch(f"/api/users/{uid}", headers=h, json={"permissions": ["tracker.read_all"]})
    assert r.status_code == 200 and r.json()["permissions"] == ["tracker.read_all"]
    assert client.patch(f"/api/users/{two_tenants['b_admin'].id}", headers=h,
                        json={"permissions": ["tracker.read_all"]}).status_code == 403


# ── S04 superadmin / global data ──────────────────────────────────────────
def test_dashboard_tracker_summary_is_tenant_scoped(client, db, two_tenants):
    make_tracker_entry(db, two_tenants["beta"], status="Blocked")
    r = client.get("/api/dashboard/summary",
                   headers=auth_headers(token_for(client, two_tenants["a_super"])))
    assert r.status_code == 200
    assert r.json().get("tracker_summary", {}) == {}


def test_settings_tenant_resolution_matches_dependency(two_tenants, db):
    from fastapi import HTTPException

    from app.api.settings import get_tenant_id
    from app.config import get_settings

    assert get_settings().TENANT_MODE == "multi"
    assert get_tenant_id(two_tenants["a_super"]) == two_tenants["alpha"].id
    platform_super = make_user(db, None, UserRole.SUPERADMIN)
    with pytest.raises(HTTPException) as e:
        get_tenant_id(platform_super)
    assert e.value.status_code == 403
