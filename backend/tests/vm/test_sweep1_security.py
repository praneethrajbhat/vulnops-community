"""Regression tests for Security Sweep 1 (run-1) findings in the Vulnerability Manager.

C# = confirmed record, N# = needs-validation lead. Synthetic organisation fixture only.
"""
import io
import time
import zipfile

import pytest
from openpyxl import Workbook

from app.config import get_settings
from app.models.user import User
from app.models.vm import ClientEstate, UserEstateAccess, VmUploadBatch
from app.services.vm import device_search as DS
from app.services.vm.scope import build_ctx
from tests.vm.conftest import upload, weekly
from tests.vm.tenable_fixtures import csv_bytes, finding, host
from tests.vm.test_org_admin import do_delete, sa, sel  # noqa: F401 (sa is a fixture)
from tests.vm.test_server_lookup import W, _setup


def _grant(client, org, user, grants):
    r = client.put(f"/api/vm/access/{org['users'][user].id}", headers=org["h"]["admin"],
                   json={"grants": [{"estate_id": org["estates"][c], "access": a} for c, a in grants]})
    assert r.status_code == 200, r.text
    return r.json()


# ── C1: wildcard search is linear ─────────────────────────────────────────
def test_c1_many_wildcards_do_not_backtrack():
    pat = DS._term_regex("*" + "a*" * 40 + "zq9")
    field = "a" * 2000
    t = time.monotonic()
    for _ in range(200):
        assert not pat.search(field)
    assert time.monotonic() - t < 1.0


@pytest.mark.parametrize("term,value,hit", [
    ("opsapp*", "opsapp01", True), ("opsapp*", "xopsapp01", False), ("opsapp*", "x-opsapp01", True),
    ("ops*app*01", "opsapp01", True), ("ops*app*01", "opsapp02", False), ("*sql*", "opsappsql01", True),
    ("*", "anything", True), ("ab*ab", "ab", False), ("ab*ab", "abab", True),
])
def test_c1_wildcard_semantics_preserved(term, value, hit):
    assert bool(DS._term_regex(term).search(value)) is hit


def test_c1_term_count_is_bounded():
    with pytest.raises(DS.SearchError):
        DS.parse_searches(" ".join(f"t{i:03d}" for i in range(DS.MAX_TERMS + 1)))


# ── C2: legacy /api/tracker honours estate grants ─────────────────────────
def _track(client, org, code, plugin="100004"):
    r = client.post("/api/vm/fixflow", headers=org["h"]["admin"],
                    json={"action": "track", "estate_ids": [org["estates"][code]], "host_type": "S",
                          "plugin_id": plugin})
    assert r.status_code == 200, r.text


def test_c2_legacy_tracker_estate_scope(client, org, db):
    _track(client, org, "CORP")
    _track(client, org, "RND", "100002")
    eng = org["users"]["eng"]
    eng.permissions = ["tracker.read_all", "tracker.write_all"]
    db.commit()
    _grant(client, org, "eng", [("CORP", "read")])
    rows = client.get("/api/tracker", headers=org["h"]["eng"]).json()
    items = rows["items"] if isinstance(rows, dict) else rows
    plugins = {r["plugin_id"] for r in items}
    assert plugins == {"100004"}                               # RND row hidden
    corp_id = next(r["id"] for r in items)
    r = client.patch(f"/api/tracker/{corp_id}", headers=org["h"]["eng"], json={"engineer_comment": "x"})
    assert r.status_code == 403                                # read-only estate
    _grant(client, org, "eng", [("CORP", "write")])
    assert client.patch(f"/api/tracker/{corp_id}", headers=org["h"]["eng"],
                        json={"engineer_comment": "x"}).status_code == 200


# ── C3: risk register needs write access ──────────────────────────────────
def test_c3_read_only_user_cannot_change_risks(client, org):
    h_eng = org["h"]["eng"]
    r = client.post("/api/vm/risks", headers=org["h"]["admin"], json={"fields": {"risk_id": "RR-S1"}})
    assert r.status_code == 201
    rid = r.json()["id"]
    _grant(client, org, "eng", [("RND", "read")])
    assert client.post("/api/vm/risks", headers=h_eng, json={"fields": {"risk_id": "RR-S2"}}).status_code == 403
    assert client.patch(f"/api/vm/risks/{rid}", headers=h_eng, json={"fields": {"status": "x"}}).status_code == 403
    assert client.post("/api/vm/risks/paste", headers=h_eng, json={"text": "Risk ID\tTitle\nRR-S1\tx"}).status_code == 403


# ── C4: padded xlsx dimension is bounded ──────────────────────────────────
_CT = ('<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
       '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
       '<Default Extension="xml" ContentType="application/xml"/>'
       '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.'
       'spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/'
       'vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
_RELS = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
         'officeDocument" Target="xl/workbook.xml"/></Relationships>')
_WB = ('<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
       'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
       '<sheet name="Master" sheetId="1" r:id="rId1"/></sheets></workbook>')
_WBR = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
        'worksheet" Target="worksheets/sheet1.xml"/></Relationships>')


def _padded_xlsx(last_row: int) -> bytes:
    """~1.5 KB workbook: one cell at row N with a forged dimension A1:XFD<N>."""
    sheet = (f'<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             f'<dimension ref="A1:XFD{last_row}"/><sheetData><row r="{last_row}"><c r="A{last_row}" '
             f't="inlineStr"><is><t>x</t></is></c></row></sheetData></worksheet>')
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", _CT), ("_rels/.rels", _RELS), ("xl/workbook.xml", _WB),
                           ("xl/_rels/workbook.xml.rels", _WBR), ("xl/worksheets/sheet1.xml", sheet)):
            z.writestr(name, data)
    return b.getvalue()


def test_c4_forged_xlsx_dimension_is_bounded():
    from app.services.vm import inventory_import
    t = time.monotonic()
    inventory_import.parse_master_workbook(_padded_xlsx(400))        # was ~1.6 s and 6.5M cells
    with pytest.raises(ValueError):                                   # 1M padded rows: stops at MAX_ROWS
        inventory_import.parse_master_workbook(_padded_xlsx(1_048_576))
    assert time.monotonic() - t < 15


def test_c4_inventory_import_returns_422_for_forged_sheet(client, org):
    files = {"file": ("msl.xlsx", _padded_xlsx(1_048_576),
                      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}
    r = client.post("/api/vm/inventory/import", headers=org["h"]["admin"], data={"kind": "master", "dry_run": "true"},
                    files=files)
    assert r.status_code == 422


# ── C5: losing every granted estate fails closed ─────────────────────────
def test_c5_estate_delete_does_not_widen_access(client, org, db):
    _grant(client, org, "eng", [("OPS", "read")])
    db.expire_all()
    assert db.get(User, org["users"]["eng"].id).vm_all_estates is False
    db.query(UserEstateAccess).filter(UserEstateAccess.user_id == org["users"]["eng"].id).delete()  # FK cascade
    db.commit()
    me = client.get("/api/vm/me", headers=org["h"]["eng"]).json()
    assert me["estates"] == []
    # an explicit empty grant list means "all estates"
    _grant(client, org, "eng", [])
    me = client.get("/api/vm/me", headers=org["h"]["eng"]).json()
    assert len(me["estates"]) == 5 and all(e["writable"] for e in me["estates"])


# ── C8 / C12 (+ Phase 5 note): lookup and notes honour estate scope ──────
def test_c8_lookup_hides_out_of_scope_inventory_and_notes(client, org):
    h = _setup(client, org)
    assert client.put("/api/vm/notes/raillinux1", headers=h,
                      json={"fields": {"owner": "RND Ops", "notes": "rail only"}}).status_code == 200
    _grant(client, org, "eng", [("CORP", "read")])
    res = client.get("/api/vm/lookup", headers=org["h"]["eng"], params={"q": "opsappsql01,raillinux1,oldbox9"}).json()
    for r in res["results"]:
        assert r["servers"] == [] and r["aws"] == [] and r["client_decommissioned"] == [] and r["notes"] == {}
    mine = client.get("/api/vm/lookup", headers=org["h"]["eng"], params={"q": "fieldweb1"}).json()["results"][0]
    assert [s.get("name") or s.get("server name") for s in mine["servers"]]   # CORP server still visible


def test_c12_notes_write_needs_device_estate_write(client, org):
    h = _setup(client, org)
    assert client.put("/api/vm/notes/raillinux1", headers=h, json={"fields": {"owner": "RND Ops"}}).status_code == 200
    _grant(client, org, "eng", [("CORP", "write")])
    r = client.put("/api/vm/notes/raillinux1", headers=org["h"]["eng"], json={"fields": {}})
    assert r.status_code == 404 and "RND Ops" not in r.text
    assert client.put("/api/vm/notes/buslinux2", headers=org["h"]["eng"],
                      json={"fields": {"owner": "Bus team"}}).status_code == 200
    _grant(client, org, "eng", [(c, "write" if c == "CORP" else "read") for c in ("APPS", "OPS", "RND", "CORP", "CORPX")])
    assert client.put("/api/vm/notes/raillinux1", headers=org["h"]["eng"],
                      json={"fields": {"owner": "x"}}).status_code == 403


# ── C11: a superadmin archive cannot be reversed by a tenant admin ───────
def test_c11_tenant_admin_cannot_reactivate_archived_estate(client, org, db):
    from datetime import datetime, timezone
    e = db.get(ClientEstate, org["estates"]["CORPX"])
    e.archived_at, e.is_active = datetime.now(timezone.utc), False
    db.commit()
    r = client.patch(f"/api/vm/estates/{e.id}", headers=org["h"]["admin"], json={"is_active": True})
    assert r.status_code == 409
    db.expire_all()
    assert db.get(ClientEstate, e.id).is_active is False


# ── C13: fix-flow obeys the assigned-only tracker rule ────────────────────
def test_c13_fixflow_send_it_respects_assignment(client, org, db):
    _track(client, org, "CORP")                                   # assigned to the admin
    eng = org["users"]["eng"]
    eng.permissions = ["tracker.read_all"]
    db.commit()
    _grant(client, org, "eng", [("CORP", "write")])
    for action in ("send_it", "untrack_it"):
        r = client.post("/api/vm/fixflow", headers=org["h"]["eng"],
                        json={"action": action, "estate_ids": [org["estates"]["CORP"]], "host_type": "S",
                              "plugin_id": "100004"})
        assert r.status_code == 403, (action, r.text)


# ── C15: estate deletion finds batches by every target-estate key ────────
def test_c15_item_estates_cover_all_pipeline_keys():
    from app.services import org_admin
    assert org_admin._item_estates({"chosen_estate_id": "e1", "detection": {"estate_id": "e2"}}) == {"e1", "e2"}
    assert org_admin._item_estates({"estates": [{"estate_id": "e3"}, {"code": "x"}]}) == {"e3"}
    assert "waiting" not in org_admin.ACTIVE_BATCH


def test_c15_estate_delete_cancels_pending_batch(client, org, db, sa):
    b = upload(client, org["h"]["admin"], W, [("corp.csv", csv_bytes([finding("x1", host("busbox1"), "100004")]))],
               commit=False)
    assert b["status"] == "preview"
    body = sel(estates=[(org["estates"]["CORP"], org["tenant"].id)])
    _, r = do_delete(client, sa["h"], body)
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.get(VmUploadBatch, b["id"]).status == "cancelled"
    r = client.patch(f"/api/vm/uploads/batches/{b['id']}/items/0", headers=org["h"]["admin"],
                     json={"chosen_estate_id": org["estates"]["RND"], "confirm_override": True})
    assert r.status_code == 409


# ── C16: organisation deletion removes the deleted users' audit logs ─────
def test_c16_plan_deletes_user_audit_logs_without_nullifying_first():
    from types import SimpleNamespace

    from app.services import org_admin
    sel = org_admin.Selection(tenants=[SimpleNamespace(id="t1")])
    steps = org_admin.plan(sel)
    assert not [s for s in steps if s.table == "user_audit_logs" and s.kind == "nullify" and s.column == "user_id"]
    assert [s for s in steps if s.table == "user_audit_logs" and s.kind == "delete"]


# ── N4 / N6: row cap and aggregate staging quota ─────────────────────────
def test_n4_weekly_row_cap(client, org, monkeypatch):
    monkeypatch.setattr(get_settings(), "VM_MAX_ROWS", 2)
    rows = [finding(f"r{i}", host(f"capbox{i}"), "100004") for i in range(3)]
    r = client.post("/api/vm/uploads/batches", headers=org["h"]["admin"], data={"week_ending": W, "kind": "weekly"},
                    files=[("files", ("corp.csv", csv_bytes(rows), "text/csv"))])
    b = client.get(f"/api/vm/uploads/batches/{r.json()['id']}", headers=org["h"]["admin"]).json()
    assert b["items"][0]["status"] == "error" and "more than" in b["items"][0].get("error", str(b["items"][0]))


def test_n6_staging_quota_and_open_batch_limit(client, org, monkeypatch):
    h = org["h"]["admin"]
    data = csv_bytes([finding("q1", host("quotabox"), "100004")])
    monkeypatch.setattr(get_settings(), "VM_STAGING_QUOTA_BYTES", len(data) + 10)
    assert upload(client, h, W, [("corp.csv", data)], commit=False)["status"] == "preview"
    r = client.post("/api/vm/uploads/batches", headers=h, data={"week_ending": W, "kind": "weekly"},
                    files=[("files", ("fb2.csv", data, "text/csv"))])
    assert r.status_code == 413
    monkeypatch.setattr(get_settings(), "VM_STAGING_QUOTA_BYTES", 10 ** 9)
    monkeypatch.setattr(get_settings(), "VM_MAX_OPEN_BATCHES", 1)
    assert client.post("/api/vm/uploads/batches/open", headers=h,
                       data={"week_ending": W, "kind": "weekly"}).status_code == 429


# ── hardening: upload batch mutations need the batch writer ──────────────
def test_batch_mutations_need_writer(client, org):
    b = upload(client, org["h"]["admin"], W, [("corp.csv", csv_bytes([finding("w1", host("wbox"), "100004")]))],
               commit=False)
    _grant(client, org, "eng", [("CORP", "read")])
    for call in (lambda: client.post(f"/api/vm/uploads/batches/{b['id']}/commit", headers=org["h"]["eng"]),
                 lambda: client.delete(f"/api/vm/uploads/batches/{b['id']}", headers=org["h"]["eng"]),
                 lambda: client.patch(f"/api/vm/uploads/batches/{b['id']}/items/0", headers=org["h"]["eng"],
                                      json={"skip": True})):
        assert call().status_code == 404
