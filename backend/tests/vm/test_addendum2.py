"""Addendum 2 (Part 2 of 2): open/fixed pairing, AssetOwner split, per-finding severity,
Raw matrix, tracker bulk actions, asset lists, All time, desktop deck.
Synthetic organisation fixture only."""
import io

from openpyxl import load_workbook

from app.models.vm import VmFinding
from app.models.vuln_tracker import TrackerEntry
from tests.vm.conftest import upload, weekly
from tests.vm.tenable_fixtures import csv_bytes, finding, host

W, W2 = "2026-10-30", "2026-11-06"


def _batch(client, h, files, week=W):
    return upload(client, h, week, [(n, csv_bytes(r)) for n, r in files], commit=False)


def _commit(client, h, b):
    r = client.post(f"/api/vm/uploads/batches/{b['id']}/commit", headers=h)
    assert r.status_code == 202, r.text
    return r.json()


# ── §1-3: six-file upload, AIO split, open/fixed pairing ─────────────────
def _aio(state, fixed=""):
    return [finding(f"{state}-b1", host("busbox1", owner="Bus"), "100001", state=state, fixed=fixed),
            finding(f"{state}-g1", host("opsbox1", owner="OPS"), "100002", state=state, fixed=fixed),
            finding(f"{state}-r1", host("railbox1", owner="RNDLAB"), "100003", state=state, fixed=fixed),
            finding(f"{state}-d1", host("dualbox", owner="Bus"), "100004", state=state, fixed=fixed),
            finding(f"{state}-x1", host("nobody1", owner="Unknown Co"), "100005", state=state, fixed=fixed)]


def _dual(rows):
    import json
    for r in rows:
        if r["asset.host_name"] == "dualbox":
            r["asset.tags"] = json.dumps([{"category": "Host Type", "value": "Server"},
                                          {"category": "AssetOwner", "value": "Bus"},
                                          {"category": "AssetOwner", "value": "LAB"}])
    return rows


def test_six_file_upload_splits_pairs_and_saves_five(client, org, db):
    h = org["h"]["admin"]
    files = [("aio-active.csv", _dual(_aio("ACTIVE"))), ("aio-fixed.csv", _dual(_aio("FIXED", "2026-10-28"))),
             ("apps-active.csv", [finding("a1", host("appsbox", owner="APPS"), "100006")]),
             ("apps-fixed.csv", [finding("a2", host("appsbox", owner="APPS"), "100007", state="FIXED", fixed="2026-10-28")]),
             ("corpx-active.csv", [finding("l1", host("corpxbox", owner="CORPX"), "100008")]),
             ("corpx-fixed.csv", [finding("l2", host("corpxbox", owner="CORPX"), "100009", state="FIXED", fixed="2026-10-28")])]
    b = _batch(client, h, files)
    items = b["items"]
    parents = [i for i in items if i["status"] == "split"]
    assert len(parents) == 2 and all("Split by AssetOwner tag" in p["message"] for p in parents)
    assert "1 rows with no known AssetOwner" in parents[0]["message"]
    kids = [i for i in items if i.get("by_tag")]
    assert sorted({k["chosen_estate_code"] for k in kids}) == ["CORP", "OPS", "RND"] and len(kids) == 6
    merged = [i for i in items if i["status"] == "merged"]
    assert len(merged) == 5                                    # CORP, OPS, RND, APPS, CORPX fixed rows
    ready = [i for i in items if i["status"] == "ready"]
    assert len(ready) == 5, [(i["file_name"], i["status"], i.get("blockers")) for i in items]
    corp = next(i for i in ready if i["chosen_estate_code"] == "CORP")
    assert corp["counts"]["open"] == 2 and corp["counts"]["fixed_kept"] == 2
    assert any("Includes the Fixed rows" in w for w in corp["warnings"])
    # the estate of a tag-split child cannot be changed
    assert client.patch(f"/api/vm/uploads/batches/{b['id']}/items/{corp['index']}", headers=h,
                        json={"chosen_estate_id": org["estates"]["APPS"]}).status_code == 409
    res = _commit(client, h, b)
    assert res["status"] == "saved" and len(res["saved"]) == 5, res
    after = client.get(f"/api/vm/uploads/batches/{b['id']}", headers=h).json()
    assert all(i["status"] in ("saved", "split") for i in after["items"])
    # dual-tagged device is kept in both CORP and RND
    rnd = db.query(VmFinding).filter(VmFinding.estate_id == org["estates"]["RND"]).all()
    assert {f.plugin_id for f in rnd} >= {"100003", "100004"}


def test_fixed_only_without_partner_is_blocked(client, org):
    h = org["h"]["admin"]
    b = _batch(client, h, [("apps-fixed.csv", [finding("a2", host("appsbox", owner="APPS"), "100007", state="FIXED",
                                                         fixed="2026-10-28")])])
    it = b["items"][0]
    assert it["status"] == "blocked" and it["blockers"][0].startswith("Fixed rows only")
    assert not any("No Active or New" in x for x in it["blockers"])
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/commit", headers=h).status_code == 422


def test_skipping_a_partner_skips_both(client, org):
    h = org["h"]["admin"]
    b = _batch(client, h, [("apps-active.csv", [finding("a1", host("appsbox", owner="APPS"), "100006")]),
                           ("apps-fixed.csv", [finding("a2", host("appsbox", owner="APPS"), "100007", state="FIXED",
                                                      fixed="2026-10-28")])])
    op = next(i for i in b["items"] if i.get("paired_with"))
    b = client.patch(f"/api/vm/uploads/batches/{b['id']}/items/{op['index']}", headers=h, json={"skip": True}).json()
    assert all(i.get("skip") for i in b["items"])


def test_single_combined_export_still_works(client, org):
    weekly(client, org["h"]["admin"], W, "apps.csv", [
        finding("c1", host("appsbox", owner="APPS"), "100006"),
        finding("c2", host("appsbox", owner="APPS"), "100007", state="FIXED", fixed="2026-10-28")])


# ── §4: per-finding severity ──────────────────────────────────────────────
def test_per_finding_severity(client, org, db):
    h = org["h"]["admin"]
    weekly(client, h, W, "apps.csv", [finding("s1", host("box1", owner="APPS"), "200001", sev="Critical"),
                                     finding("s2", host("box2", owner="APPS"), "200001", sev="High"),
                                     finding("s3", host("box3", owner="APPS"), "200001", sev="Medium")])
    stored = {f.finding_key: f.severity for f in db.query(VmFinding).filter(VmFinding.plugin_id == "200001")}
    assert stored == {"s1": "Critical", "s2": "High", "s3": "Medium"}
    m = client.get("/api/vm/matrix", headers=h, params={"estates": "APPS"}).json()
    assert m["totals"]["Critical"] == 1 and m["totals"]["High"] == 1 and m["totals"]["Medium"] == 1
    r = client.post("/api/vm/search", headers=h, json={"estates": "APPS", "chips": [
        {"field": "severity", "op": "eq", "value": "Medium"}]}).json()
    assert [i["host"].lower() for i in r["items"]] == ["box3"]


# ── §5: Raw (as Tenable) ──────────────────────────────────────────────────
def test_raw_matrix_ignores_page_rules(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W, "apps.csv", [finding("r1", host("keep1", owner="APPS"), "300001"),
                                     finding("r2", host("decom1", owner="APPS"), "300002"),
                                     finding("r3", host("keep1", owner="APPS"), "300003", state="FIXED",
                                             fixed="2026-10-28")])
    e = org["estates"]["APPS"]
    assert client.post("/api/vm/exclusions", headers=h, json={"estate_id": e, "kind": "keep_out", "device": "decom1",
                                                              "effective_on": "2026-10-01"}).status_code == 201
    ruled = client.get("/api/vm/matrix", headers=h, params={"estates": "APPS"}).json()
    raw = client.get("/api/vm/matrix", headers=h, params={"estates": "APPS", "raw": True}).json()
    assert sum(ruled["totals"].values()) == 1 and sum(raw["totals"].values()) == 2 and raw["raw"] is True
    hosts = {i["host"].lower() for i in client.post("/api/vm/search", headers=h, json={"estates": "APPS", "raw": True}).json()["items"]}
    assert hosts == {"keep1", "decom1"}


# ── §7: tracker bulk actions ──────────────────────────────────────────────
def _track(client, org, code, pid):
    r = client.post("/api/vm/fixflow", headers=org["h"]["admin"],
                    json={"action": "track", "estate_ids": [org["estates"][code]], "host_type": "S", "plugin_id": pid})
    assert r.status_code == 200, r.text


def test_tracker_bulk_actions(client, org, db):
    h = org["h"]["admin"]
    weekly(client, h, W, "apps.csv", [finding("t1", host("box1", owner="APPS"), "400001"),
                                     finding("t2", host("box1", owner="APPS"), "400002")])
    _track(client, org, "APPS", "400001")
    _track(client, org, "APPS", "400002")
    ids = [i["id"] for i in client.get("/api/vm/tracker", headers=h).json()["items"]]
    bulk = lambda **b: client.post("/api/vm/tracker/bulk", headers=h, json={"ids": ids, **b})
    assert bulk(action="status", status="In Progress").json() == {"done": 2, "skipped": 0}
    assert bulk(action="status", status="In Progress").json()["skipped"] == 2
    assert bulk(action="send_it").json()["done"] == 2
    items = client.get("/api/vm/tracker", headers=h).json()["items"]
    assert all(i["it_team"] for i in items)
    assert bulk(action="status", status="Remediated").json()["done"] == 2
    assert all(t.resolved_at for t in db.query(TrackerEntry).filter(TrackerEntry.id.in_(ids)))
    assert bulk(action="take_off_it").json()["done"] == 2
    assert bulk(action="mark_untrack").json()["done"] == 2
    assert all(i["mark_untrack"] for i in client.get("/api/vm/tracker", headers=h).json()["items"])
    hist = client.get(f"/api/vm/tracker/{ids[0]}/history", headers=h).json()
    assert "took it off the IT team list" in str(hist)
    assert bulk(action="untrack").json()["done"] == 2
    assert client.get("/api/vm/tracker", headers=h).json()["items"] == []


def test_tracker_bulk_respects_estate_scope(client, org, db):
    h = org["h"]["admin"]
    weekly(client, h, W, "apps.csv", [finding("t1", host("box1", owner="APPS"), "400001")])
    _track(client, org, "APPS", "400001")
    tid = client.get("/api/vm/tracker", headers=h).json()["items"][0]["id"]
    eng = org["users"]["eng"]
    eng.permissions = ["tracker.read_all", "tracker.write_all"]
    db.commit()
    client.put(f"/api/vm/access/{eng.id}", headers=h,
               json={"grants": [{"estate_id": org["estates"]["APPS"], "access": "read"}]})
    r = client.post("/api/vm/tracker/bulk", headers=org["h"]["eng"], json={"ids": [tid], "action": "send_it"})
    assert r.status_code == 403
    r = client.post("/api/vm/tracker/bulk", headers=org["h"]["eng"], json={"ids": [tid], "action": "untrack"})
    assert r.status_code == 403


# ── §8: asset remediation lists ───────────────────────────────────────────
def test_asset_lists_files_and_ages(client, org):
    h = org["h"]["admin"]
    rows = [finding(f"h{i}", host("bigbox", owner="APPS"), str(500000 + i), sev="Critical", first="2026-01-01")
            for i in range(7)] + [finding("n1", host("newbox", owner="APPS"), "500100", sev="Critical", first="2026-10-29")]
    weekly(client, h, W, "apps.csv", rows)
    r = client.get("/api/vm/exports/asset-lists", headers=h,
                   params={"estates": "APPS", "lists": "high_priority,high_impact", "ages": "90+ Days"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/vnd.openxml")
    wb = load_workbook(io.BytesIO(r.content))
    assert wb.sheetnames == ["High priority", "High Impact (most findings)"]
    hi = wb["High Impact (most findings)"]
    assert "90+ Days" in hi.cell(1, 4).value
    assert [str(hi.cell(i, 1).value).lower() for i in range(2, hi.max_row + 1)] == ["bigbox"]
    z = client.get("/api/vm/exports/asset-lists", headers=h,
                   params={"estates": "APPS", "lists": "high_impact,it_team"})
    assert z.headers["content-type"] == "application/zip"
    assert client.get("/api/vm/exports/asset-lists", headers=h,
                      params={"estates": "APPS", "lists": "high_impact", "ages": "bogus"}).status_code == 422


# ── §9: All time ──────────────────────────────────────────────────────────
def test_all_time_period(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W, "apps.csv", [finding("p1", host("box1", owner="APPS"), "600001")])
    weekly(client, h, W2, "apps.csv", [finding("p1", host("box1", owner="APPS"), "600001")])
    s = client.get("/api/vm/summary", headers=h, params={"estates": "APPS", "period": "all"}).json()
    assert str(s["period"]["start"]) == "2026-08-31" and str(s["period"]["end"]) == W2


# ── §6: weekly deck (desktop split) ───────────────────────────────────────
def test_weekly_deck_with_desktop_split(client, org):
    h = org["h"]["admin"]
    d = lambda n: host(n, kind="desktop", owner="APPS")
    weekly(client, h, W, "apps.csv", [finding("d1", d("desk1"), "700001"), finding("d2", d("desk2"), "700002"),
                                     finding("d3", d("desk3"), "700002")])
    _ = client.post("/api/vm/fixflow", headers=h, json={"action": "send_it", "estate_ids": [org["estates"]["APPS"]],
                                                         "host_type": "D", "plugin_id": "700002"})
    weekly(client, h, W2, "apps.csv", [finding("d1", d("desk1"), "700001", state="FIXED", fixed="2026-11-04"),
                                      finding("d2", d("desk2"), "700002", state="FIXED", fixed="2026-11-04"),
                                      finding("d3", d("desk3"), "700002")])
    from app.api.vm import exports as EX
    from app.services.vm.scope import build_ctx
    from tests.factories import TEST_PASSWORD  # noqa: F401
    r = client.get("/api/vm/exports/deck", headers=h, params={"kind": "weekly", "estates": "APPS", "host_type": "D"})
    assert r.status_code == 200 and len(r.content) > 1000
    assert EX._top4([[str(i), "", 0, ""] for i in range(6)])[-1][0] == "+ 2 more"
    _ = build_ctx
