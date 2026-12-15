"""Stored history figures must equal the live calculation, follow every input
change, and stay inside the organisation / estate scope."""
from sqlalchemy import text

from app.models.vm import VmDerivedState
from tests.vm.conftest import weekly
from tests.vm.test_history_window import week_rows

ENDPOINTS = ["/api/vm/summary?period=90d", "/api/vm/summary?period=30d&host_type=S",
             "/api/vm/trend?period=90d", "/api/vm/trend?period=30d&host_type=D",
             "/api/vm/fixed?period=90d", "/api/vm/fixed?period=custom&start=2026-09-20&end=2026-10-10",
             "/api/vm/compare?period=30d", "/api/vm/trend/week?week=2026-10-02", "/api/vm/uploads"]


def _strip(x):
    if isinstance(x, dict):
        return {k: _strip(v) for k, v in x.items() if k not in ("updating",)}
    if isinstance(x, list):
        return [_strip(v) for v in x]
    return x


def _all(client, h):
    return {u: _strip(client.get(u, headers=h).json()) for u in ENDPOINTS}


def _live(client, db, h):
    """Drop the stored figures: the next request calculates live."""
    db.execute(text("DELETE FROM vm_derived_state"))
    db.execute(text("DELETE FROM vm_trend_points"))
    db.execute(text("DELETE FROM vm_fix_events"))
    db.commit()
    out = {}
    for u in ENDPOINTS:
        db.execute(text("DELETE FROM vm_derived_state"))
        db.commit()
        out[u] = _strip(client.get(u, headers=h).json())
    return out


def _stored(client, db, h):
    out = _all(client, h)
    assert db.query(VmDerivedState).filter(VmDerivedState.inputs_key.isnot(None)).count() >= 2
    return out


def test_stored_figures_equal_live_and_follow_input_changes(client, db, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    for w in range(7):
        wk, rows = week_rows(w)
        weekly(client, h, wk.isoformat(), "corp.csv", rows)
    weekly(client, h, "2026-10-16", "rnd.csv", week_rows(1)[1])
    stored = _stored(client, db, h)
    assert stored == _live(client, db, h)

    # every workflow change that alters the calculation is followed
    risk = client.post("/api/vm/risks", headers=h, json={"fields": {"risk_id": "R-9", "response": "Accept"}}).json()
    assert client.post("/api/vm/fixflow", headers=h, json={"action": "accept_rr", "estate_ids": [corp], "host_type": "S",
                                                           "plugin_id": "100001", "risk_id": risk["id"]}).status_code == 200
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "decommissioned", "device": "h1",
                                                        "effective_on": "2026-10-01"})
    assert client.put("/api/vm/settings", headers=h, json={"exploitable_epss": 0.5}).status_code == 200
    after = _stored(client, db, h)
    assert after != stored                                     # the figures moved
    assert after == _live(client, db, h)                       # and equal a fresh calculation


def test_stale_figures_are_flagged_then_rebuilt(client, db, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    for w in range(3):
        wk, rows = week_rows(w)
        weekly(client, h, wk.isoformat(), "corp.csv", rows)
    first = client.get("/api/vm/summary?estates=CORP", headers=h).json()
    assert first["updating"] is False
    # an input changes outside the API (no change hook): the next read serves the
    # stored figures flagged as updating and queues the rebuild (eager in tests)
    db.execute(text("UPDATE vm_plugins SET kev = true WHERE tenant_id = :t AND plugin_id = '100000'"),
               {"t": org["tenant"].id})
    db.commit()
    stale = client.get("/api/vm/summary?estates=CORP", headers=h).json()
    assert stale["updating"] is True and stale["overall"] == first["overall"]
    fresh = client.get("/api/vm/summary?estates=CORP", headers=h).json()
    assert fresh["updating"] is False and fresh["overall"] != first["overall"]


def test_stored_figures_respect_scope(client, db, org):
    h = org["h"]["admin"]
    wk, rows = week_rows(0)
    weekly(client, h, wk.isoformat(), "corp.csv", rows)
    client.get("/api/vm/summary", headers=h)
    other = client.get("/api/vm/summary", headers=org["h"]["other"]).json()
    assert other["overall"]["open"] == 0 and [e["code"] for e in other["estates"]] == ["ZZ"]
    assert client.get("/api/vm/trend?estates=CORP", headers=org["h"]["other"]).json()["points"] == []
    n = db.execute(text("SELECT count(*) FROM vm_trend_points WHERE tenant_id <> :t"), {"t": org["tenant"].id}).scalar()
    assert n == 0


def test_open_views_identical_without_tenable_fixed_rows(client, db, org):
    """Skipping Tenable-FIXED rows for open / accepted / scheduled views changes nothing."""
    from app.services.vm import analysis
    from app.services.vm.scope import build_ctx
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    for w in range(3):
        wk, rows = week_rows(w)
        weekly(client, h, wk.isoformat(), "corp.csv", rows)
    client.post("/api/vm/exclusions", headers=h, json={"estate_id": corp, "kind": "keep_out", "device": "h2",
                                                        "effective_on": "2026-09-01"})
    db.expire_all()
    ctx = build_ctx(db, org["users"]["admin"], org["tenant"].id)
    full, _, _ = analysis.snapshot(db, ctx, ctx.select("CORP"))
    lean, _, _ = analysis.snapshot(db, ctx, ctx.select("CORP"), skip_tenable_fixed=True)
    keep = (analysis.OPEN, analysis.ACCEPTED, analysis.SCHEDULED)
    assert any(r["state"] == "F" for r in full)
    assert sorted(r["id"] for r in full if r["status"] in keep) == sorted(r["id"] for r in lean if r["status"] in keep)
    assert analysis.matrix(full) == analysis.matrix(lean)
    for st in ("open", "accepted", "scheduled", "fixed", "all"):
        assert client.post("/api/vm/search", headers=h, json={"estates": "CORP", "status": st}).status_code == 200
