"""Addendum 1 §5: weekly retention keeps history correct (before/after comparison)."""
from datetime import date, timedelta

from app.models.vuln_tracker import TrackerEntry
from app.models.vm import DeviceExclusion, Risk, RiskLink
from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host

S1, S2, D1 = host("srv1"), host("srv2"), host("lap1", "desktop")
START = date(2026, 9, 7)          # a Monday


def _day(n):
    return (START + timedelta(days=n)).isoformat()


def _rows(n):
    """Daily uploads over 3 weeks with: an explicit FIXED, inferred fixes in mid-week,
    a finding that appears and is fixed inside one week, and a reopen."""
    r = [finding("keep", S1, "100001", "Critical", first="2026-08-01")]
    # The devices continue to appear in the scan after the target finding is absent.
    r.extend([finding("s2-present", S2, "100006", "Info"), finding("d1-present", D1, "100007", "Info")])
    if n < 4:
        r.append(finding("inf", S2, "100002", "High", first="2026-08-20"))           # gone from day 4: inferred fix
    if n >= 4:
        r.append(finding("exp", S1, "100003", "Critical", state="FIXED", first="2026-08-01", fixed=_day(3)))
    else:
        r.append(finding("exp", S1, "100003", "Critical", first="2026-08-01"))
    if n in (8, 9):
        r.append(finding("blip", D1, "100004", "Medium", first=_day(8)))               # appears + gone in week 2
    if n in (1, 2) or n >= 16:
        r.append(finding("re", D1, "100005", "Low", first="2026-08-10"))               # open, gone, back
    return r


def _load(client, h, days):
    for n in days:
        weekly(client, h, _day(n), "corp.csv", _rows(n))


def _fixed(client, h):
    rep = client.get("/api/vm/fixed?estates=CORP&period=custom&start=2026-08-01&end=2026-12-31", headers=h).json()
    return rep["total"]


def _events(db, org):
    from app.services.vm import analysis
    from app.services.vm.scope import build_ctx
    db.expire_all()
    ctx = build_ctx(db, org["users"]["admin"], org["tenant"].id)
    h = analysis.estate_history(db, ctx, ctx.select("CORP"))[org["estates"]["CORP"]]
    return sorted((f["finding_key"], f["fixed_on"], f["kind"]) for f in analysis.compute_fixes(h))


def test_retention_preserves_fixes_and_workflow(client, db, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    _load(client, h, range(0, 19))                                  # 19 daily uploads, 3 weeks
    # workflow records that must survive
    client.post("/api/vm/fixflow", headers=h, json={"action": "send_it", "estate_ids": [corp], "host_type": "S",
                                                     "plugin_id": "100001"})
    risk = client.post("/api/vm/risks", headers=h, json={"fields": {"risk_id": "R-RET", "response": "Accept"}}).json()
    client.post("/api/vm/fixflow", headers=h, json={"action": "accept_rr", "estate_ids": [corp], "host_type": "D",
                                                     "plugin_id": "100005", "risk_id": risk["id"]})
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "decommissioned", "device": "oldbox",
                                                        "effective_on": _day(2)})
    before_events, before_fixed = _events(db, org), _fixed(client, h)
    assert ("inf", date(2026, 9, 11), "inferred") in before_events
    assert any(k == "blip" for k, *_ in before_events)

    cand = client.get("/api/vm/uploads/retention-candidates?estates=CORP", headers=h).json()["ids"]
    assert len(cand) == 19 - 3                                      # one kept per Mon-Sun week
    pv = client.post("/api/vm/uploads/retention/preview", headers=h, json={"ids": cand}).json()
    assert pv["blocked"] == [] and pv["impact"]["CORP"]["fix_events_to_pin"] >= 2 and pv["confirm_token"]
    assert set(pv["kept"]) >= {"tracker items", "risk register and links", "decommissioned devices"}
    d = client.post("/api/vm/uploads/delete", headers=h, json={"ids": cand, "confirm_token": pv["confirm_token"]}).json()
    assert len(d["deleted"]) == 16 and d["fix_events_preserved"] == pv["impact"]["CORP"]["fix_events_to_pin"]

    assert _events(db, org) == before_events                        # every fix: same date and kind
    assert _fixed(client, h) == before_fixed
    ups = client.get("/api/vm/uploads?estates=CORP", headers=h).json()
    assert sorted(u["week_ending"] for u in ups) == [_day(6), _day(13), _day(18)]
    db.expire_all()
    assert db.query(TrackerEntry).filter(TrackerEntry.estate_id == corp).count() == 1
    assert db.query(RiskLink).filter(RiskLink.estate_id == corp).count() == 1 and db.query(Risk).count() >= 1
    assert db.query(DeviceExclusion).filter(DeviceExclusion.estate_id == corp).count() == 1


def test_retention_guards(client, org):
    h = org["h"]["admin"]
    _load(client, h, [0, 1, 7])
    ups = {u["week_ending"]: u["id"] for u in client.get("/api/vm/uploads?estates=CORP", headers=h).json()}
    # every upload of a week, and the latest upload, are refused
    pv = client.post("/api/vm/uploads/retention/preview", headers=h, json={"ids": [ups[_day(0)], ups[_day(1)]]}).json()
    assert any("every upload of the week" in b for b in pv["blocked"]) and "confirm_token" not in pv
    pv = client.post("/api/vm/uploads/retention/preview", headers=h, json={"ids": [ups[_day(7)]]}).json()
    assert any("latest upload is always kept" in b for b in pv["blocked"])
    # a token for one selection cannot delete another, and goes stale when history changes
    tok = client.post("/api/vm/uploads/retention/preview", headers=h, json={"ids": [ups[_day(0)]]}).json()["confirm_token"]
    assert client.post("/api/vm/uploads/delete", headers=h, json={"ids": [ups[_day(1)]], "confirm_token": tok}).status_code == 409
    weekly(client, h, _day(8), "corp.csv", _rows(8))
    assert client.post("/api/vm/uploads/delete", headers=h, json={"ids": [ups[_day(0)]], "confirm_token": tok}).status_code == 409
    assert client.post("/api/vm/uploads/retention/preview", headers=org["h"]["eng"],
                       json={"ids": [ups[_day(0)]]}).status_code == 403
    assert client.post("/api/vm/uploads/retention/preview", headers=org["h"]["other"],
                       json={"ids": [ups[_day(0)]]}).status_code in (403, 404)
