"""Global Rules filter: Applied (default) vs Raw (as Tenable). Raw changes
calculations only: it never alters stored rules or upload records, never
widens estate scope and never drives shared tracker reconciliation.
Synthetic organisation fixture only."""
import io

from openpyxl import load_workbook

from app.models.vm import ChangeLog, DeviceExclusion, EstateRule, VmFinding
from app.models.vuln_tracker import TrackerEntry
from tests.vm.conftest import weekly
from tests.vm.test_vm_api import W2, base_rows

RAW = {"X-VM-Rules": "raw"}
RAW_OPEN = 5                                      # base_rows: 5 Active rows, 1 Fixed


def _raw(h):
    return {**h, **RAW}


def _open(client, h, estates="CORP"):
    return client.get(f"/api/vm/summary?estates={estates}", headers=h).json()["overall"]["open"]


def _apply_every_rule(client, h, corp):
    risk = client.post("/api/vm/risks", headers=h, json={"fields": {"risk_id": "R-1", "response": "Accept"}}).json()
    assert client.post("/api/vm/fixflow", headers=h, json={"action": "accept_rr", "estate_ids": [corp], "host_type": "S",
                                                           "plugin_id": "100002", "device": "srv1",
                                                           "risk_id": risk["id"]}).status_code == 200
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "decommissioned", "device": "srv2",
                                                        "effective_on": "2026-10-28"})
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "manual_fix", "device": "srv1",
                                                        "plugin_ids": ["100001"], "effective_on": "2026-10-29"})
    client.post("/api/vm/rules", headers=h, json={"estate_id": corp, "rule_type": "accepted_risk", "plugin_pattern": "chrome"})


def test_raw_ignores_every_rule_and_applied_keeps_them(client, org, db):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    assert _open(client, h) == _open(client, _raw(h)) == RAW_OPEN
    _apply_every_rule(client, h, corp)
    assert _open(client, h) == 0                                   # every Active row is covered by a rule
    assert _open(client, _raw(h)) == RAW_OPEN
    assert client.get("/api/vm/summary?estates=CORP&rules=raw", headers=h).json()["overall"]["open"] == RAW_OPEN
    # matrix and search agree with the summary in each mode
    for hh, n in ((h, 0), (_raw(h), RAW_OPEN)):
        m = client.get("/api/vm/matrix?estates=CORP", headers=hh).json()
        assert sum(m["totals"].values()) == n
        assert client.post("/api/vm/search", headers=hh, json={"estates": "CORP"}).json()["total"] == n
    assert client.get("/api/vm/matrix?estates=CORP", headers=_raw(h)).json()["raw"] is True
    fixed = client.post("/api/vm/search", headers=_raw(h), json={"estates": "CORP", "status": "fixed"}).json()
    assert fixed["total"] == 1                                     # only Tenable's own Fixed row
    # finding-level severity is kept in Raw
    m = client.get("/api/vm/matrix?estates=CORP", headers=_raw(h)).json()["totals"]
    assert m["Critical"] == 1 and m["High"] == 2 and m["Medium"] == 1 and m["Low"] == 1
    # rule pages stay Applied and the rules themselves are untouched
    ex = client.get("/api/vm/exclusions?estates=CORP&kind=decommissioned", headers=_raw(h)).json()
    assert ex[0]["findings_cleared"] == 2
    assert db.query(DeviceExclusion).count() == 2 and db.query(EstateRule).count() == 1
    assert db.query(VmFinding).filter(VmFinding.estate_id == corp).count() == 6


def test_scheduled_exclusion_and_keep_out(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    client.post("/api/vm/rules", headers=h, json={"estate_id": corp, "rule_type": "scheduled_exclusion", "host_pattern": "dsk1"})
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "keep_out", "device": "srv2",
                                                        "effective_on": "2026-10-01"})
    assert _open(client, h) == 2 and _open(client, _raw(h)) == RAW_OPEN
    hosts = {i["host"].lower() for i in client.post("/api/vm/search", headers=_raw(h), json={"estates": "CORP"}).json()["items"]}
    assert hosts == {"srv1", "srv2", "dsk1"}


def test_raw_never_widens_estate_scope(client, org, db):
    h = org["h"]["admin"]
    weekly(client, h, W2, "corp.csv", base_rows())
    eng = org["users"]["eng"]
    client.put(f"/api/vm/access/{eng.id}", headers=h, json={"grants": [{"estate_id": org["estates"]["APPS"], "access": "read"}]})
    e = _raw(org["h"]["eng"])
    assert client.get("/api/vm/summary?estates=CORP", headers=e).json()["overall"]["open"] == 0
    assert client.post("/api/vm/search", headers=e, json={"estates": "CORP"}).json()["total"] == 0
    assert client.get("/api/vm/lookup?q=srv1", headers=e).json()["results"][0]["tenable"] == []
    other = _raw(org["h"]["other"])
    assert client.post("/api/vm/search", headers=other, json={}).json()["total"] == 0


def test_lookup_trend_fixed_and_exports_follow_the_mode(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    _apply_every_rule(client, h, corp)
    look = lambda hh: client.get("/api/vm/lookup?q=srv1", headers=hh).json()["results"][0]["tenable"][0]["open"]
    assert look(h) == 0 and look(_raw(h)) == 2
    tr = lambda hh: client.get("/api/vm/trend?estates=CORP&period=all", headers=hh).json()["points"][-1]["open"]
    assert tr(h) == 0 and tr(_raw(h)) == RAW_OPEN
    for path in ("/api/vm/fixed?estates=CORP&period=all", "/api/vm/compare?period=all", "/api/vm/top-fixes?estates=CORP"):
        assert client.get(path, headers=_raw(h)).status_code == 200, path

    def sheet_rows(hh):
        r = client.get("/api/vm/exports/progress-review?estates=CORP", headers=hh)
        assert r.status_code == 200, r.text
        wb = load_workbook(io.BytesIO(r.content))
        return sum(ws.max_row for ws in wb.worksheets)
    assert sheet_rows(_raw(h)) > sheet_rows(h)
    for path in ("/api/vm/exports/deck?estates=CORP", "/api/vm/exports/asset-lists?estates=CORP"):
        assert client.get(path, headers=_raw(h)).status_code == 200, path


def _tracker_state(db):
    db.expire_all()
    return sorted((t.id, t.status, t.resolved_at, t.mostly_fixed, t.last_open, t.checked_upload_id,
                   tuple(t.device_keys or ()), t.dev_start) for t in db.query(TrackerEntry))


def test_raw_browsing_never_mutates_tracker_and_reconcile_stays_applied(client, org, db):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    assert client.post("/api/vm/fixflow", headers=h, json={"action": "track", "estate_ids": [corp], "host_type": "S",
                                                           "plugin_id": "100002"}).status_code == 200
    tid = client.get("/api/vm/tracker?estates=CORP", headers=h).json()["items"][0]["id"]
    assert client.post("/api/vm/tracker/bulk", headers=h, json={"ids": [tid], "action": "status",
                                                                 "status": "Remediated"}).json()["done"] == 1
    from datetime import date, datetime, timezone
    t = db.get(TrackerEntry, tid)
    t.resolved_at = datetime.combine(date.fromisoformat(W2), datetime.min.time(), tzinfo=timezone.utc)
    db.commit()
    # tracker 7-day grace: Applied treats the item as fixed, Raw does not
    n = lambda hh: client.post("/api/vm/search", headers=hh, json={"estates": "CORP"}).json()["total"]
    assert n(h) == RAW_OPEN - 2 and n(_raw(h)) == RAW_OPEN
    trk = lambda: db.query(ChangeLog).filter(ChangeLog.entity_type == "tracker").count()
    before, logs = _tracker_state(db), trk()
    for path in ("/api/vm/summary?estates=CORP", "/api/vm/matrix?estates=CORP", "/api/vm/tracker?estates=CORP",
                 "/api/vm/trend?estates=CORP&period=all", "/api/vm/fixed?estates=CORP&period=all", "/api/vm/compare",
                 "/api/vm/top-fixes", "/api/vm/lookup?q=srv1", "/api/vm/nav-counts",
                 "/api/vm/exports/progress-review", "/api/vm/exports/deck?estates=CORP", "/api/vm/exports/tracker"):
        assert client.get(path, headers=_raw(h)).status_code == 200, path
    client.post("/api/vm/search", headers=_raw(h), json={"estates": "CORP"})
    assert _tracker_state(db) == before and trk() == logs
    # the next upload, even when sent from a browser in Raw, reconciles with Applied maths
    rows = [r for r in base_rows() if r["definition.id"] != "100002"]
    weekly(client, _raw(h), "2026-11-13", "corp.csv", rows)
    it = client.get("/api/vm/tracker?estates=CORP", headers=h).json()["items"][0]
    assert it["status"] == "Remediated" and it["devices"]["fixed"] == 2 and it["devices"]["open_now"] == 0
    weekly(client, _raw(h), "2026-11-27", "corp.csv", base_rows())
    assert client.get("/api/vm/tracker?estates=CORP", headers=h).json()["items"][0]["status"] == "Open"
