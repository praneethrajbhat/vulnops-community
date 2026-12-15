"""End-to-end Vulnerability Manager API tests on synthetic Tenable exports."""
import io

import pytest
from openpyxl import Workbook

from app.models.vm import VmFinding, VmUpload
from app.models.vuln_tracker import TrackerEntry
from tests.vm.conftest import upload, weekly
from tests.vm.tenable_fixtures import csv_bytes, finding, host

W1, W2, W3 = "2026-10-23", "2026-10-30", "2026-11-06"
SRV1, SRV2, DSK1 = host("srv1"), host("srv2"), host("dsk1", "desktop")


def base_rows():
    return [
        finding("f1", SRV1, "100001", "Critical", first="2026-10-01", cvss="9.8", kev="true"),  # age 29 @W2
        finding("f2", SRV1, "100002", "High", first="2026-10-25"),                               # age 5
        finding("f3", SRV2, "100002", "High", first="2026-10-20"),                               # age 10 -> due soon
        finding("f4", SRV2, "100003", "Medium", first="2026-08-01"),                             # age 90 -> due soon
        finding("f5", DSK1, "100004", "Low", first="2026-01-01", name="Google Chrome < 130.0.1 Multiple Vulnerabilities"),
        finding("f6", DSK1, "100005", "High", state="FIXED", first="2026-09-01", fixed="2026-10-28"),
    ]


# ── P1: feature flag, estates, isolation ──────────────────────────────────
def test_feature_flag_and_estates(client, db, org):
    from app.models.user import UserRole
    from tests.factories import auth_headers, make_tenant, make_user, token_for

    t = make_tenant(db, "noflag")
    u = make_user(db, t, UserRole.TENANT_ADMIN)
    assert client.get("/api/vm/me", headers=auth_headers(token_for(client, u))).status_code == 404
    me = client.get("/api/vm/me", headers=org["h"]["admin"]).json()
    assert [e["code"] for e in me["estates"]] == ["APPS", "OPS", "RND", "CORP", "CORPX"]
    assert [e["code"] for e in client.get("/api/vm/me", headers=org["h"]["other"]).json()["estates"]] == ["ZZ"]


def test_unauthenticated_vm_routes_rejected(client, org):
    for path in ("/api/vm/me", "/api/vm/summary", "/api/vm/matrix", "/api/vm/uploads", "/api/vm/lookup?q=srv1"):
        assert client.get(path).status_code in (401, 403)


# ── P2: upload, detection, warnings, blockers, replace, undo, retention ────
def test_upload_detects_by_name_then_content(client, db, org):
    h = org["h"]["admin"]
    b, res = weekly(client, h, W1, "corp-weekly.csv", base_rows())
    item = b["items"][0]
    assert item["detection"]["method"] == "name" and item["chosen_estate_code"] == "CORP"
    assert res["saved"][0]["estate_code"] == "CORP"
    counts = res["saved"][0]["counts"]
    assert counts["open"] == 5 and counts["fixed_kept"] == 1 and counts["assets"] == 3
    # second upload, misleading name: content wins with a warning
    b = upload(client, h, W2, [("rnd-export.csv", csv_bytes(base_rows()))], commit=False)
    item = b["items"][0]
    assert item["detection"]["method"] == "assets-not-name" and item["chosen_estate_code"] == "CORP"
    assert any("suggests RND" in w for w in item["warnings"])
    # choosing another estate than the content match is a blocker until confirmed
    b = client.patch(f"/api/vm/uploads/batches/{b['id']}/items/0", headers=h,
                     json={"chosen_estate_id": org["estates"]["RND"]}).json()
    assert any("differs from the content match" in x for x in b["items"][0]["blockers"])
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/commit", headers=h).status_code == 422
    client.delete(f"/api/vm/uploads/batches/{b['id']}", headers=h)


def test_last_fixed_export_is_blocked_and_override(client, org):
    h = org["h"]["admin"]
    rows = [finding("x1", SRV1, "100001", state="FIXED", fixed="2026-10-20"),
            finding("x2", SRV1, "100002", state="FIXED", fixed="2026-10-21")]
    # Addendum 2 §2: a Fixed-only export is blocked until its open export is in the batch;
    # the "save anyway" override is not offered for it.
    b, c = upload(client, h, W1, [("corp.csv", csv_bytes(rows))])
    assert c.status_code == 422 and "Resolve blockers" in c.text
    assert b["items"][0]["blockers"][0].startswith("Fixed rows only")
    b, c = upload(client, h, W1, [("corp.csv", csv_bytes(rows))], adjust={0: {"confirm_no_open": True}})
    assert c.status_code == 422


def test_scan_health_file_rejected_in_weekly(client, org):
    rows = [finding("c1", SRV1, "141118", "Info"), finding("c2", SRV2, "104410", "Info")]
    b, c = upload(client, org["h"]["admin"], W1, [("corp.csv", csv_bytes(rows))])
    assert b["items"][0]["status"] == "error" and "Scan health" in b["items"][0]["error"]


def test_replace_undo_history_retention(client, db, org):
    h = org["h"]["admin"]
    weekly(client, h, W1, "corp.csv", base_rows())
    b = upload(client, h, W1, [("corp.csv", csv_bytes(base_rows()[:2]))], commit=False)
    assert any("replaces it" in w for w in b["items"][0]["warnings"])
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/commit", headers=h).json()["status"] == "saved"
    hist = client.get("/api/vm/uploads?estates=CORP", headers=h).json()
    assert len(hist) == 1 and hist[0]["counts"]["open"] == 2 and hist[0]["replaces_upload_id"]
    assert client.post(f"/api/vm/uploads/{hist[0]['id']}/undo", headers=h).status_code == 200
    hist = client.get("/api/vm/uploads?estates=CORP", headers=h).json()
    assert len(hist) == 1 and hist[0]["counts"]["open"] == 5
    # two uploads in the same Mon-Sun week: the earlier one is the retention candidate
    weekly(client, h, "2026-10-21", "corp.csv", base_rows())
    cand = client.get("/api/vm/uploads/retention-candidates?estates=CORP", headers=h).json()["ids"]
    earlier = [u for u in client.get("/api/vm/uploads?estates=CORP", headers=h).json() if u["week_ending"] == "2026-10-21"]
    assert cand == [earlier[0]["id"]]
    assert client.post("/api/vm/uploads/delete", headers=org["h"]["eng"], json={"ids": cand}).status_code == 403
    assert client.post("/api/vm/uploads/delete", headers=h, json={"ids": cand}).status_code == 409   # no preview
    tok = client.post("/api/vm/uploads/retention/preview", headers=h, json={"ids": cand}).json()["confirm_token"]
    d = client.post("/api/vm/uploads/delete", headers=h, json={"ids": cand, "confirm_token": tok}).json()
    assert d["deleted"][0]["week_ending"] == "2026-10-21"


def test_fixed_window_keep_from(client, db, org):
    h = org["h"]["admin"]
    rows = base_rows() + [finding("old", SRV1, "100009", state="FIXED", fixed="2026-07-01")]
    _, res = weekly(client, h, W2, "corp.csv", rows)
    assert res["saved"][0]["counts"]["fixed_kept"] == 1            # 2026-07-01 < 2026-08-31 dropped
    up = db.get(VmUpload, res["saved"][0]["upload_id"])
    keys = {f.finding_key for f in db.query(VmFinding).filter(VmFinding.upload_id == up.id)}
    assert "old" not in keys and "f6" in keys


# ── P3: SLA, matrix, summary, search, fixes, trend ─────────────────────────
def test_priority_summary_and_matrix(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W2, "corp.csv", base_rows())
    s = client.get("/api/vm/summary?estates=CORP", headers=h).json()
    corp = s["estates"][0] if s["estates"][0]["code"] == "CORP" else None
    o = s["overall"]
    assert o["open"] == 5 and o["high_priority"] == 3
    assert o["by_class"] == {"Critical": 1, "High": 2, "Medium": 1, "Low": 1, "Info": 0}
    m = client.get("/api/vm/matrix?estates=CORP", headers=h).json()
    cell = {(c["severity"], c["bucket"]): c for c in m["cells"]}
    assert cell[("Critical", "15-30")]["value"] == 1
    assert cell[("High", "0-7")]["value"] == 1 and cell[("High", "8-14")]["value"] == 1
    assert cell[("Medium", "61-90")]["value"] == 1 and cell[("Low", "181+")]["value"] == 1
    assert m["totals"]["High"] == 2
    ma = client.get("/api/vm/matrix?estates=CORP&count=assets", headers=h).json()
    assert ma["totals"]["High"] == 2
    r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "chips": [{"field": "kev", "op": "eq", "value": True}]}).json()
    assert r["items"][0]["exploitable"] is True


def test_search_chips_grouping_and_host_type(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W2, "corp.csv", base_rows())
    r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "chips": [
        {"field": "severity", "op": "eq", "value": "High"}, {"field": "asset", "op": "contains", "value": "srv2"},
        {"field": "severity", "op": "eq", "value": "Critical", "join": "or"}]}).json()
    assert sorted(i["plugin_id"] for i in r["items"]) == ["100001", "100002"] and r["total"] == 2
    assert client.post("/api/vm/search", headers=h, json={"estates": "CORP", "host_type": "D"}).json()["total"] == 1
    g = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "group_by": "plugins"}).json()
    p2 = next(i for i in g["items"] if i["plugin_id"] == "100002")
    assert p2["findings"] == 2 and p2["asset_count"] == 2
    g = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "group_by": "patches"}).json()
    assert any(i["label"] == "Google Chrome update" for i in g["items"])
    assert client.post("/api/vm/search", headers=h, json={"estates": "CORP", "q": "192.0.2."}).json()["total"] == 5
    assert client.post("/api/vm/search", headers=h, json={"chips": [{"field": "nope", "op": "eq", "value": 1}]}).status_code == 422


def test_fixes_trend_compare(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W1, "corp.csv", base_rows())
    w2 = [finding("f1", SRV1, "100001", "Critical", state="FIXED", first="2026-10-01", fixed="2026-10-27"),
          # f2 absent -> inferred fix on W2
          finding("f3", SRV2, "100002", "High", first="2026-10-20"),
          finding("f4", SRV2, "100003", "Medium", first="2026-08-01"),
          finding("f5", DSK1, "100004", "Low", first="2026-01-01"),
          finding("f7", SRV1, "100006", "Medium", first="2026-10-29", state="NEW")]
    weekly(client, h, W2, "corp.csv", w2)
    t = client.get("/api/vm/trend?estates=CORP&period=90d", headers=h).json()
    p2 = [p for p in t["points"] if p["week_ending"] == W2][0]
    # Fixed since previous upload = fixes dated in (W1, W2]: f1 explicit 10-27,
    # f2 inferred 10-30, and f6 (explicit last_fixed 10-28 in the W1 export).
    assert p2["fixed"] == 3 and p2["new"] == 1 and p2["open"] == 4
    assert p2["fixed_by_class"] == {"Critical": 1, "High": 2}
    fx = client.get("/api/vm/fixed?estates=CORP&period=90d", headers=h).json()
    assert fx["total"] == 3
    cmp_ = client.get("/api/vm/compare?estates=CORP,RND&period=30d", headers=h).json()["rows"]
    corp = next(r for r in cmp_ if r["code"] == "CORP")
    assert corp["open"] == 4 and corp["fixed_in_period"] == 3 and corp["critical"] == 0
    assert next(r for r in cmp_ if r["code"] == "RND")["as_at"] is None
    wk = client.get(f"/api/vm/trend/week?week={W2}&estates=CORP", headers=h).json()
    assert wk["fixes"] >= 2 and wk["top"]


# ── P4: fix-flow, tracker, risk register, exclusions, rules ────────────────
def test_fix_flow_tracker_and_auto_remediation(client, db, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W1, "corp.csv", base_rows())
    r = client.post("/api/vm/fixflow", headers=h, json={"action": "track", "estate_ids": [corp], "host_type": "S",
                                                         "plugin_id": "100002"})
    assert r.json()["states"]["CORP"] == "trk"
    r = client.post("/api/vm/fixflow", headers=h, json={"action": "send_it", "estate_ids": [corp], "host_type": "S",
                                                         "plugin_id": "100002", "note": "please patch"})
    assert r.json()["states"]["CORP"] == "it"
    items = client.get("/api/vm/tracker?estates=CORP", headers=h).json()["items"]
    it = items[0]
    assert it["devices"]["start"] == 2 and it["devices"]["open_now"] == 2 and it["tab"] == "In progress"
    assert client.patch(f"/api/vm/tracker/{it['id']}", headers=h, json={"ticket_ref": "INC123", "change_ref": "CHG9"}).status_code == 200
    client.post(f"/api/vm/tracker/{it['id']}/comments", headers=h, json={"text": "patched srv1"})
    hist = client.get(f"/api/vm/tracker/{it['id']}/history", headers=h).json()
    assert hist["comments"][0]["text"] == "patched srv1" and any("ticket_ref" in l["what"] for l in hist["log"])
    # next upload without the plugin -> auto Remediated
    rows = [r for r in base_rows() if r["definition.id"] != "100002"]
    weekly(client, h, W2, "corp.csv", rows)
    it = client.get("/api/vm/tracker?estates=CORP", headers=h).json()["items"][0]
    assert it["status"] == "Remediated" and it["tab"] == "Remediated" and it["devices"]["fixed"] == 2
    # back again more than 7 days later -> reopens
    weekly(client, h, "2026-11-13", "corp.csv", base_rows())
    assert client.get("/api/vm/tracker?estates=CORP", headers=h).json()["items"][0]["status"] == "Open"


def test_device_specific_risk_acceptance(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    risk = client.post("/api/vm/risks", headers=h, json={"fields": {"risk_id": "R-1", "response": "Accept",
                                                                     "review_period": "6 months"}}).json()
    r = client.post("/api/vm/fixflow", headers=h, json={"action": "accept_rr", "estate_ids": [corp], "host_type": "S",
                                                         "plugin_id": "100002", "device": "srv1", "risk_id": risk["id"]})
    assert r.status_code == 200
    s = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "status": "all",
                                                       "chips": [{"field": "plugin_id", "op": "eq", "value": "100002"}]}).json()
    status = {i["host"]: (i["status"], i["chip"]) for i in s["items"]}
    assert status["SRV1"] == ("accepted", "rr") and status["SRV2"][0] == "open" and status["SRV2"][1] != "rr"
    # a risk whose Response is not an acceptance does not accept
    client.patch(f"/api/vm/risks/{risk['id']}", headers=h, json={"fields": {"response": "Treat"}})
    s = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "chips": [{"field": "plugin_id", "op": "eq", "value": "100002"}]}).json()
    assert s["total"] == 2
    reg = client.get("/api/vm/risks", headers=h).json()
    assert reg["risks"][0]["links"][0]["hosts"] == ["srv1"] and reg["risks"][0]["calculated"]["needs_review"] is True


def test_risk_paste(client, org):
    h = org["h"]["admin"]
    txt = "Risk ID\tRisk Type\tResponse\nR-9\tCyber\tAccept\nR-10\tCyber\tTreat\n"
    assert client.post("/api/vm/risks/paste", headers=h, json={"text": txt}).json() == {"added": 2, "updated": 0}
    assert client.post("/api/vm/risks/paste", headers=h, json={"text": "R-9\t\tCyber\n"}).json()["updated"] == 1


def test_exclusions_and_rules(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "decommissioned", "device": "SRV2.corp.example",
                                                        "effective_on": "2026-10-28", "reason": "retired"})
    assert client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]["open"] == 3
    ex = client.get("/api/vm/exclusions?estates=CORP", headers=h).json()
    assert ex[0]["device_key"] == "srv2" and ex[0]["findings_cleared"] == 2
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "manual_fix", "device": "srv1",
                                                        "plugin_ids": ["100001"], "effective_on": "2026-10-29"})
    assert client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]["open"] == 2
    client.post("/api/vm/rules", headers=h, json={"estate_id": corp, "rule_type": "accepted_risk", "plugin_pattern": "chrome"})
    o = client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]
    assert o["open"] == 1 and o["accepted"] == 1
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "keep_out", "device": "srv1",
                                                        "effective_on": "2026-10-29"})
    assert client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]["open"] == 0
    # manual fix lasts only until the next upload shows Tenable's view
    client.delete(f"/api/vm/exclusions/{[x for x in client.get('/api/vm/exclusions?estates=CORP&kind=keep_out', headers=h).json()][0]['id']}", headers=h)
    weekly(client, h, W3, "corp.csv", base_rows())
    s = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "chips": [{"field": "plugin_id", "op": "eq", "value": "100001"}]}).json()
    assert s["total"] == 1


# ── P5: scan health, inventory, lookup ────────────────────────────────────
def _cred(fid, h, pid, seen_days_ago=2, state="ACTIVE", output=""):
    from datetime import date, timedelta
    seen = (date(2026, 10, 30) - timedelta(days=seen_days_ago)).isoformat()
    r = finding(fid, h, pid, "Info", state=state, output=output)
    r["last_seen"] = seen + "T00:00:00Z"
    r["asset.last_authenticated_scan_time"] = ""
    return r


def test_scan_health_multi_estate(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W2, "corp.csv", base_rows())                           # CORP fingerprint + no-result source
    rail = host("rsrv1", owner="RNDLAB")
    rows = [_cred("s1", SRV1, "141118", output="Protocol : SMB\nPort : 445\nUser : 'corp\\svc'"),
            _cred("s2", SRV2, "104410", output="Protocol : SMB\nPort : 445\nUser : 'corp\\svc'\nFailed to authenticate"),
            _cred("s3", rail, "110723", output="No credentials provided"),
            _cred("s4", host("ghost", owner="Unknown"), "141118")]
    b = upload(client, h, W2, [("creds.csv", csv_bytes(rows))], kind="scan_health", commit=False)
    summ = next(i for i in b["items"] if i.get("kind") == "summary")
    assert {e["estate_code"] for e in summ["estates"]} == {"CORP", "RND"} and summ["unmatched"] == 1
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/commit", headers=h).json()["status"] == "saved"
    d = client.get("/api/vm/scan-health", headers=h).json()
    corp = next(c for c in d["cards"] if c["code"] == "CORP")
    # srv1 healthy, srv2 failing, dsk1 not in export -> No result (or Healthy via recent agent auth)
    assert corp["counts"]["Healthy"] >= 1 and corp["counts"]["Credentials failing"] == 1 and corp["devices"] == 3
    rnd = next(c for c in d["cards"] if c["code"] == "RND")
    assert rnd["counts"] == {"No credentials": 1} and d["not_properly_scanned"] >= 2
    devs = client.get("/api/vm/scan-health/devices?estates=CORP&status=Credentials failing", headers=h).json()["devices"]
    assert devs[0]["host"] == "SRV2" and devs[0]["why"].startswith("SMB 445: 1 account rejected")


def _master_xlsx() -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Master"
    ws.append(["Domain", "Server Name", "Server Role", "Server IP Address", "Service", "Service Owner", "Operating System"])
    ws.append(["corp", "SRV1", "Web", "192.0.2.50", "Payroll", "", "Windows Server 2019"])
    ws.append(["corp", "SRV9", "DB", "192.0.2.59", "Billing", "Bob", "Windows Server 2022"])
    so = wb.create_sheet("Service Owners")
    so.append(["Domain", "Service", "Service Owner"])
    so.append(["corp", "Payroll", "Pat Owner"])
    dc = wb.create_sheet("Decomissioned")
    dc.append(["Server Name", "Notes"])
    dc.append(["OLD1", "retired 2025"])
    aws = wb.create_sheet("AWS Data")
    aws.append(["Name", "State", "Instance ID", "Private IP", "Account", "Region"])
    aws.append(["srv1", "running", "i-0abc123def4567890", "192.0.2.50", "prod-account", "eu-west-2"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def test_inventory_import_and_lookup(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W2, "corp.csv", base_rows())
    data = _master_xlsx()
    files = {"file": ("msl.xlsx", data, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}
    dry = client.post("/api/vm/inventory/import", headers=h, data={"kind": "master", "dry_run": "true"}, files=files).json()
    assert dry["counts"]["servers"] == 2 and dry["counts"]["aws"] == 1 and "Service Owners" in dry["counts"]["sheets"]
    assert client.post("/api/vm/inventory/import", headers=org["h"]["eng"], data={"kind": "master"}, files=files).status_code == 403
    assert client.post("/api/vm/inventory/import", headers=h, data={"kind": "master"}, files=files).status_code == 200
    r = client.get("/api/vm/lookup?q=srv1", headers=h).json()["results"][0]
    assert r["match"] == "exact" and r["servers"][0]["owner"] == "Pat Owner" and r["aws"][0]["instance_id"] == "i-0abc123def4567890"
    assert r["tenable"][0]["estate_code"] == "CORP" and r["tenable"][0]["open_by_class"]["Critical"] == 1
    assert client.get("/api/vm/lookup?q=i-0abc123def4567890", headers=h).json()["results"][0]["aws"]
    assert client.get("/api/vm/lookup?q=192.0.2.59", headers=h).json()["results"][0]["servers"][0]["name"] == "SRV9"
    wild = client.get("/api/vm/lookup?q=rv9", headers=h).json()["results"][0]
    assert wild["match"] == "wildcard" and wild["servers"]
    client.put("/api/vm/notes/srv1.corp.example", headers=h, json={"fields": {"owner": "Team A", "x": "ignored"}})
    assert client.get("/api/vm/lookup?q=srv1", headers=h).json()["results"][0]["notes"]["srv1"] == {"owner": "Team A"}
    assert client.get("/api/vm/lookup?q=srv1", headers=org["h"]["other"]).json()["results"][0]["servers"] == []


def test_retired_ownership_preserves_rows_and_uses_current_fixer_rules(client, db, org):
    from app.models.vm import AcctRow, InventoryItem, InventorySource

    h = org["h"]["admin"]
    weekly(client, h, W2, "corp.csv", base_rows())
    tenant = org["tenant"].id
    source = InventorySource(tenant_id=tenant, kind="accountability", label="Legacy ownership",
                             file_name="legacy.xlsx", is_current=True)
    db.add(source)
    db.flush()
    item = InventoryItem(tenant_id=tenant, source_id=source.id, item_type="accountability",
                         short_key="srv2", data={"owner": "OPS", "plugin_id": "100003"})
    row = AcctRow(tenant_id=tenant, sheet="F", tenant_label="Bus", plugin_id="100003",
                  name="Legacy dependency", devices=["srv2"], notes="Preserve this note")
    db.add_all([item, row])
    db.commit()
    for auth in (h, org["h"]["eng"], org["h"]["other"]):
        assert client.get("/api/vm/ownership", headers=auth).status_code == 404
        assert client.get("/api/vm/ownership/export", headers=auth).status_code == 404
        assert client.delete(f"/api/vm/ownership/rows/{row.id}", headers=auth).status_code == 404
    assert client.delete(f"/api/vm/inventory/sources/{source.id}", headers=h).status_code == 404
    assert client.get("/api/vm/inventory/sources", headers=h).json() == []
    assert client.post("/api/vm/inventory/import", headers=h, data={"kind": "accountability"},
                       files={"file": ("legacy.xlsx", b"synthetic")}).status_code == 422
    for rules in ("applied", "raw"):
        hdr = h | {"X-VM-Rules": rules}
        items = client.post("/api/vm/search", headers=hdr, json={"estates": "CORP"}).json()["items"]
        fixers = {(i["host"], i["plugin_id"]): i["fixer"] for i in items}
        assert fixers[("SRV2", "100003")] == "Aster Kite"
        assert fixers[("DSK1", "100004")] == "Client IT"
        lookup = client.get("/api/vm/lookup?q=srv2", headers=hdr).json()["results"][0]
        assert "ownership" not in lookup and lookup["tenable"][0]["who_fixes"] == {"Aster Kite": 2}
    db.refresh(source)
    db.refresh(item)
    db.refresh(row)
    assert source.is_current and item.data["owner"] == "OPS"
    assert row.notes == "Preserve this note" and row.devices == ["srv2"]


# ── isolation ─────────────────────────────────────────────────────────────
def test_org_and_estate_isolation(client, db, org):
    from app.models.user import UserRole
    from tests.factories import auth_headers, make_user, token_for

    h = org["h"]["admin"]
    _, res = weekly(client, h, W2, "corp.csv", base_rows())
    up_id = res["saved"][0]["upload_id"]
    asset_id = client.post("/api/vm/search", headers=h, json={"estates": "CORP"}).json()["items"][0]["asset_id"]
    o = org["h"]["other"]
    assert client.post(f"/api/vm/uploads/{up_id}/undo", headers=o).status_code == 404
    assert client.get(f"/api/vm/assets/{asset_id}", headers=o).status_code == 404
    assert client.post("/api/vm/search", headers=o, json={"estates": "CORP"}).json()["total"] == 0
    assert client.get("/api/vm/summary?estates=CORP", headers=o).json()["overall"]["open"] == 0
    # estate-restricted engineer: RND only, read-only
    eng = make_user(db, org["tenant"], UserRole.TENANT_USER)
    client.put(f"/api/vm/access/{eng.id}", headers=h, json={"grants": [{"estate_id": org["estates"]["RND"], "access": "read"}]})
    he = auth_headers(token_for(client, eng))
    assert [e["code"] for e in client.get("/api/vm/me", headers=he).json()["estates"]] == ["RND"]
    assert client.get(f"/api/vm/assets/{asset_id}", headers=he).status_code == 404
    assert client.post("/api/vm/search", headers=he, json={"estates": "CORP"}).json()["total"] == 0
    assert client.post("/api/vm/uploads/batches", headers=he, data={"week_ending": W2},
                       files=[("files", ("a.csv", b"x", "text/csv"))]).status_code == 403
    assert client.put(f"/api/vm/access/{eng.id}", headers=org["h"]["eng"], json={"grants": []}).status_code == 403


def test_legacy_tracker_rows_preserved_and_linked(client, db, org):
    """Existing tracker entries (no host type) keep working in /api/tracker;
    the seed script links them to estates by label."""
    from app.models.vuln_tracker import TrackerTenant
    from tests.factories import make_tracker_entry
    import importlib.util
    from tests.vm.conftest import BACKEND, ESTATE_PLAN

    lbl = TrackerTenant(tenant_id=org["tenant"].id, name="Field")
    db.add(lbl)
    db.commit()
    e = make_tracker_entry(db, org["tenant"], label=lbl, assignee=org["users"]["admin"])
    spec = importlib.util.spec_from_file_location("seed2", BACKEND / "scripts" / "vm_seed_estates.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(org["tenant"].id, apply=True, plan_path=ESTATE_PLAN) == 0
    db.expire_all()
    assert db.get(TrackerEntry, e.id).estate_id == org["estates"]["CORP"]
    assert client.get(f"/api/tracker/{e.id}", headers=org["h"]["admin"]).status_code == 200


def test_failed_save_is_all_or_nothing_and_generic(client, db, org, monkeypatch):
    from app.services.vm import ingest

    h = org["h"]["admin"]
    calls = {"n": 0}
    real = ingest.commit_weekly_item

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("disk full at /var/lib/postgresql")
        return real(*a, **k)

    monkeypatch.setattr(ingest, "commit_weekly_item", flaky)
    b, c = upload(client, h, W2, [("corp.csv", csv_bytes(base_rows())), ("rnd.csv", csv_bytes([finding("r1", host("rs1"), "100001")]))],
                  adjust={1: {"chosen_estate_id": org["estates"]["RND"]}})
    assert c.json()["status"] == "save_error"
    assert c.json()["error"].startswith("Saving the upload failed (error id: ") and "/var/lib" not in c.json()["error"]
    assert client.get("/api/vm/uploads", headers=h).json() == []          # first file rolled back too


# ── uploads one file per request (proxy body-size limit) ──────────────────
def test_per_file_upload_flow_and_limits(client, db, org, monkeypatch):
    from pathlib import Path

    from app.config import get_settings
    from app.services.vm import ingest

    h = org["h"]["admin"]
    b = client.post("/api/vm/uploads/batches/open", headers=h, data={"week_ending": W2, "kind": "weekly"}).json()
    assert b["status"] == "receiving"
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/parse", headers=h).status_code == 422   # no files yet
    for name, rows in (("corp.csv", base_rows()), ("rnd.csv", [finding("r1", host("rs1"), "100001")])):
        r = client.post(f"/api/vm/uploads/batches/{b['id']}/files", headers=h,
                        files={"file": (name, csv_bytes(rows), "text/csv")})
        assert r.status_code == 201, r.text
    monkeypatch.setattr(get_settings(), "VM_MAX_UPLOAD_BYTES", 50)
    r = client.post(f"/api/vm/uploads/batches/{b['id']}/files", headers=h,
                    files={"file": ("big.csv", b"x" * 100, "text/csv")})
    assert r.status_code == 413 and len(client.get(f"/api/vm/uploads/batches/{b['id']}", headers=h).json()["items"]) == 2
    assert not (ingest.staging_dir(b["id"]) / "2.csv").exists()
    p = client.post(f"/api/vm/uploads/batches/{b['id']}/parse", headers=h).json()
    assert p["status"] == "preview" and [i["chosen_estate_code"] for i in p["items"]] == ["CORP", "RND"]
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/files", headers=h,
                       files={"file": ("late.csv", b"a", "text/csv")}).status_code == 409
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/files", headers=org["h"]["other"],
                       files={"file": ("x.csv", b"a", "text/csv")}).status_code == 404


def test_stale_batches_are_cleaned_up(client, db, org):
    from sqlalchemy import text

    from app.models.vm import VmUploadBatch
    from app.services.vm import ingest
    from app.tasks.vm_tasks import cleanup_stale_batches

    h = org["h"]["admin"]
    b = client.post("/api/vm/uploads/batches/open", headers=h, data={"week_ending": W2}).json()
    client.post(f"/api/vm/uploads/batches/{b['id']}/files", headers=h, files={"file": ("corp.csv", csv_bytes(base_rows()), "text/csv")})
    d = ingest.staging_dir(b["id"])
    assert any(d.iterdir())
    db.execute(text("UPDATE vm_upload_batches SET updated_at = now() - interval '2 days' WHERE id = :i"), {"i": b["id"]})
    db.commit()
    assert cleanup_stale_batches.run()["expired"] == 1
    assert not d.exists()
    db.expire_all()
    assert db.get(VmUploadBatch, b["id"]).status == "expired"


def test_undo_all_estates_to_last_week_and_bulk_mark_fixed(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W1, "corp.csv", base_rows())
    weekly(client, h, W2, "corp.csv", base_rows()[:2])
    weekly(client, h, W2, "rnd.csv", [finding("r1", host("rs1"), "100001")])
    r = client.post("/api/vm/uploads/undo-latest", headers=h, json={}).json()
    assert len(r["undone"]) == 2 and all("date removed" in m for m in r["undone"])
    hist = client.get("/api/vm/uploads", headers=h).json()
    assert [(u["estate_code"], u["week_ending"]) for u in hist] == [("CORP", W1)]
    r = client.post("/api/vm/exclusions/mark-fixed", headers=h, json={"effective_on": "2026-10-24", "items": [
        {"estate_id": corp, "device": "SRV1", "plugin_id": "100001"}, {"estate_id": corp, "device": "srv1.corp.example", "plugin_id": "100002"},
        {"estate_id": corp, "device": "SRV2", "plugin_id": "100002"}]}).json()
    assert r["created"] == 2
    assert client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]["open"] == 2   # 5 open - 3 marked
    assert client.post("/api/vm/exclusions/mark-fixed", headers=org["h"]["other"], json={"effective_on": "2026-10-24",
                       "items": [{"estate_id": corp, "device": "SRV1", "plugin_id": "100001"}]}).status_code == 404


def test_exclusions_dated_after_latest_snapshot_apply_to_current_view_only(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W1, "corp.csv", base_rows())
    weekly(client, h, W2, "corp.csv", base_rows())
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "decommissioned", "device": "srv2",
                                                        "effective_on": "2026-11-02"})            # after W2
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "manual_fix", "device": "srv1",
                                                        "plugin_ids": ["100001"], "effective_on": "2026-11-02"})
    assert client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]["open"] == 2   # 5 - srv2(2) - srv1/100001
    t = client.get("/api/vm/trend?estates=CORP&period=90d", headers=h).json()["points"]
    w1 = next(p for p in t if p["week_ending"] == W1)
    assert w1["open"] == 5                                           # history not rewritten
    weekly(client, h, W3, "corp.csv", base_rows())                    # next upload: manual fix expires, decom stays
    s = client.post("/api/vm/search", headers=h, json={"estates": "CORP"}).json()
    assert sorted((i["host"], i["plugin_id"]) for i in s["items"]) == [("DSK1", "100004"), ("SRV1", "100001"), ("SRV1", "100002")]


def test_all_estates_chip_acts_on_every_listed_estate_and_respects_scope(client, org):
    h, corp, rnd = org["h"]["admin"], org["estates"]["CORP"], org["estates"]["RND"]
    weekly(client, h, W1, "corp.csv", base_rows())
    weekly(client, h, W1, "rnd.csv", [finding("r1", host("rs1"), "100001")])
    r = client.post("/api/vm/fixflow", headers=h, json={"action": "track", "estate_ids": [corp, rnd], "host_type": "S",
                                                          "plugin_id": "100001"})
    assert r.status_code == 200 and set(r.json()["states"]) == {"CORP", "RND"}
    codes = sorted(i["estate_code"] for i in client.get("/api/vm/tracker", headers=h).json()["items"])
    assert codes == ["CORP", "RND"]
    # the destructive "stop tracking" is admin-only, for every estate in the list
    assert client.post("/api/vm/fixflow", headers=org["h"]["eng"], json={
        "action": "stop_tracking", "estate_ids": [corp, rnd], "host_type": "S", "plugin_id": "100001"}).status_code == 403
    # another tenant cannot reach these estates at all
    assert client.post("/api/vm/fixflow", headers=org["h"]["other"], json={
        "action": "track", "estate_ids": [corp, rnd], "host_type": "S", "plugin_id": "100001"}).status_code == 404


def _big_export(path, target_bytes):
    """Synthetic Tenable export of at least target_bytes (long 'output' text, which the
    parser caps and drops), 40 assets x N plugins, every finding unique."""
    import csv as _csv

    from tests.vm.tenable_fixtures import COLUMNS
    pad = "x" * 6000
    n = 0
    with open(path, "w", newline="") as f:
        w = _csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        while f.tell() < target_bytes:
            h = host(f"big{n % 40}")
            w.writerow(finding(f"big-{n}", h, str(200000 + n // 40), output=pad))
            n += 1
    return n


def _send_chunked(client, h, batch_id, path, name, chunk=16 * 1024 * 1024, corrupt=None):
    import hashlib
    import os
    size = os.path.getsize(path)
    s = client.post(f"/api/vm/uploads/batches/{batch_id}/chunked", headers=h,
                    json={"file_name": name, "size": size, "chunk_size": chunk})
    assert s.status_code == 201, s.text
    idx, digests = s.json()["index"], []
    with open(path, "rb") as f:
        for n in range(s.json()["chunks"]):
            data = f.read(chunk)
            d = hashlib.sha256(data).hexdigest()
            digests.append(d)
            if corrupt == n:   # a damaged chunk is refused, then the retry succeeds
                bad = client.put(f"/api/vm/uploads/batches/{batch_id}/chunked/{idx}/{n}",
                                 headers={**h, "X-Chunk-SHA256": d}, content=data[:-1] + b"#")
                assert bad.status_code == 422
                st = client.get(f"/api/vm/uploads/batches/{batch_id}/chunked/{idx}", headers=h).json()
                assert n not in st["received"]
            r = client.put(f"/api/vm/uploads/batches/{batch_id}/chunked/{idx}/{n}",
                           headers={**h, "X-Chunk-SHA256": d}, content=data)
            assert r.status_code == 204, r.text
    outer = hashlib.sha256("".join(digests).encode()).hexdigest()
    return idx, outer


def test_chunked_upload_of_file_over_100_mib(client, db, org, tmp_path):
    from sqlalchemy import text

    from app.services.vm import ingest

    h = org["h"]["admin"]
    path = tmp_path / "corp_big.csv"
    rows = _big_export(path, 110 * 1024 * 1024)
    assert path.stat().st_size > 100 * 1024 * 1024
    b = client.post("/api/vm/uploads/batches/open", headers=h, data={"week_ending": W2}).json()
    bid = b["id"]
    # requests larger than 16 MiB chunks are refused up front; other users cannot add chunks
    assert client.post(f"/api/vm/uploads/batches/{bid}/chunked", headers=h,
                       json={"file_name": "a.csv", "size": 10, "chunk_size": 64 * 1024 * 1024}).status_code == 422
    assert client.post(f"/api/vm/uploads/batches/{bid}/chunked", headers=org["h"]["other"],
                       json={"file_name": "a.csv", "size": 10, "chunk_size": 1 << 20}).status_code == 404
    assert client.post(f"/api/vm/uploads/batches/{bid}/chunked", headers=org["h"]["eng"],
                       json={"file_name": "a.csv", "size": 10, "chunk_size": 1 << 20}).status_code == 404
    idx, outer = _send_chunked(client, h, bid, path, "corp_big.csv", corrupt=2)
    # parsing waits until the file is complete; a wrong whole-file digest is refused
    assert client.post(f"/api/vm/uploads/batches/{bid}/parse", headers=h).status_code == 409
    assert client.post(f"/api/vm/uploads/batches/{bid}/chunked/{idx}/complete", headers=h,
                       json={"file_digest": "0" * 64}).status_code == 422
    r = client.post(f"/api/vm/uploads/batches/{bid}/chunked/{idx}/complete", headers=h, json={"file_digest": outer})
    assert r.status_code == 200, r.text
    staged = ingest.staging_dir(bid) / f"{idx}.csv"
    assert staged.stat().st_size == path.stat().st_size and not (ingest.staging_dir(bid) / f"{idx}.chunks").exists()
    p = client.post(f"/api/vm/uploads/batches/{bid}/parse", headers=h).json()
    assert p["status"] == "preview" and p["items"][0]["chosen_estate_code"] == "CORP"
    c = client.post(f"/api/vm/uploads/batches/{bid}/commit", headers=h)
    assert c.status_code == 202 and c.json()["status"] == "saved", c.text
    n = db.execute(text("SELECT count(*), count(DISTINCT finding_key) FROM vm_findings f JOIN vm_uploads u "
                        "ON u.id = f.upload_id WHERE u.estate_id = :e AND u.is_current"),
                   {"e": org["estates"]["CORP"]}).one()
    assert n[0] == rows and n[1] == rows        # every row saved once, no duplicates


def test_owner_tag_of_another_estate_is_recorded_not_moved(client, db, org):
    h = org["h"]["admin"]
    # Addendum 2 §3: rows tagged for two estates are split by AssetOwner into one upload each.
    rows = [finding("x1", host("bus1"), "100001"), finding("x2", host("grp1", owner="OPS"), "100002")]
    b, c = upload(client, h, W1, [("corp.csv", csv_bytes(rows))])
    assert c.json()["status"] == "saved" and {i["status"] for i in b["items"]} == {"split", "ready"}
    assert {u.estate_id for u in db.query(VmUpload)} == {org["estates"]["CORP"], org["estates"]["OPS"]}
    assert client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]["open"] == 1


def test_quick_filter_counts_match_their_chips(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    client.post("/api/vm/fixflow", headers=h, json={"action": "send_it", "estate_ids": [corp], "host_type": "D",
                                                     "plugin_id": "100004"})
    q = client.get("/api/vm/search/quick-counts?estates=CORP", headers=h).json()
    counts = {f["key"]: f["count"] for f in q["filters"]}
    chip = {"high_priority": ("high_priority", "eq", "true"),
            "crit_high": ("severity", "in", "Critical,High"), "exploitable": ("exploitable", "eq", "true"),
            "older_90": ("age", "gt", "90"), "it_team": ("it_team", "eq", "true")}
    for k, (f, op, v) in chip.items():
        r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "chips": [{"field": f, "op": op, "value": v}]}).json()
        assert r["total"] == counts[k], k
    assert counts["it_team"] >= 1 and q["open"] == 5
    assert client.get("/api/vm/search/quick-counts?estates=CORP", headers=org["h"]["other"]).json()["open"] == 0


def test_nav_counts_for_menu_and_upload_chips(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    client.post("/api/vm/fixflow", headers=h, json={"action": "track", "estate_ids": [corp], "host_type": "D",
                                                     "plugin_id": "100004"})
    n = client.get("/api/vm/nav-counts", headers=h).json()
    assert n["tracker"] == len(client.get("/api/vm/tracker", headers=h).json()["items"]) >= 1
    assert n["uploads"] == len(client.get("/api/vm/uploads", headers=h).json()) == 1
    assert [(x["estate_code"], x["week_ending"]) for x in n["latest"]] == [("CORP", str(W2))]
    assert client.get("/api/vm/nav-counts?estates=APPS", headers=h).json() == {"tracker": 0, "uploads": 0, "latest": []}
    assert client.get("/api/vm/nav-counts", headers=org["h"]["other"]).json()["uploads"] == 0


def test_home_cards_exploitable_is_kev_or_high_epss(client, org):
    """Home cards: Open, Past SLA, Due within 7 days, Exploitable (KEV, or EPSS >= the
    organisation's threshold, default 0.1). Same rule as the search quick filter."""
    h = org["h"]["admin"]
    rows = base_rows() + [
        finding("g1", SRV2, "100006", "Medium", epss="0.10"),      # EPSS exactly at threshold -> exploitable
        finding("g2", SRV2, "100007", "Low", epss="0.0999"),       # just below -> not
        finding("g3", DSK1, "100008", "High", epss="0.42"),        # high EPSS -> exploitable
        finding("g4", DSK1, "100009", "High", epss="0.9", state="FIXED", fixed="2026-10-28"),   # fixed -> not counted
    ]
    weekly(client, h, W2, "corp.csv", rows)
    o = client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]
    assert o["open"] == 8 and o["exploitable"] == 3          # f1 (KEV), g1, g3
    q = {f["key"]: f["count"] for f in client.get("/api/vm/search/quick-counts?estates=CORP", headers=h).json()["filters"]}
    assert q["exploitable"] == o["exploitable"]
    assert client.get("/api/vm/me", headers=h).json()["settings"]["exploitable_epss"] == 0.1
    # A different threshold is a setting; stored figures are recalculated for it.
    assert client.put("/api/vm/settings", headers=h, json={"exploitable_epss": 0.4}).status_code == 200
    assert client.put("/api/vm/settings", headers=h, json={"exploitable_epss": 1.5}).status_code == 422
    o = client.get("/api/vm/summary?estates=CORP", headers=h).json()["overall"]
    assert o["exploitable"] == 2                              # f1 (KEV), g3


def test_epss_rule_reads_percent_values():
    from app.services.vm import scoring
    assert scoring.is_exploitable(False, 0.1) and not scoring.is_exploitable(False, 0.09)
    assert scoring.is_exploitable(False, 12.0) and not scoring.is_exploitable(False, 9.0)   # 12% / 9%
    assert scoring.is_exploitable(True, None) and not scoring.is_exploitable(False, None)
