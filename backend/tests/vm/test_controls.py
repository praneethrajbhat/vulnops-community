"""Controls reference repairs (v2.1.1): risk delete and link editing, tracker detail
fields, remediation plan for ticked items, search sort and patch drill, and server-list removal. Synthetic organisation fixture only."""
import io

from openpyxl import load_workbook

from app.models.vm import ChangeLog, RiskLink
from tests.vm.conftest import weekly
from tests.vm.test_server_lookup import _setup
from tests.vm.test_vm_api import W2, base_rows


def _read_only_eng(client, org, code="CORP"):
    eng = org["users"]["eng"]
    client.put(f"/api/vm/access/{eng.id}", headers=org["h"]["admin"],
               json={"grants": [{"estate_id": org["estates"][code], "access": "read"}]})
    return org["h"]["eng"]


def test_risk_delete_and_link_edit(client, org, db):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    risk = client.post("/api/vm/risks", headers=h, json={"fields": {"risk_id": "R-9", "response": "Accept"}}).json()
    for dev in ("srv1", "srv2"):
        assert client.post("/api/vm/fixflow", headers=h, json={"action": "accept_rr", "estate_ids": [corp], "host_type": "S",
                                                               "plugin_id": "100002", "device": dev,
                                                               "risk_id": risk["id"]}).status_code == 200
    link = client.get("/api/vm/risks", headers=h).json()["risks"][0]["links"][0]
    assert sorted(link["hosts"]) == ["srv1", "srv2"]
    open_q = lambda: client.post("/api/vm/search", headers=h, json={"estates": "CORP"}).json()["total"]
    assert open_q() == 3
    # edit the link down to one device: that device's finding counts as open again
    r = client.patch(f"/api/vm/risk-links/{link['id']}", headers=h, json={"hosts": ["SRV1"], "reason": "vendor fix pending",
                                                                          "review_by": "2027-01-01"})
    assert r.status_code == 200
    l = client.get("/api/vm/risks", headers=h).json()["risks"][0]["links"][0]
    assert l["hosts"] == ["srv1"] and l["reason"] == "vendor fix pending" and l["review_by"] == "2027-01-01"
    assert open_q() == 4
    # a read-only user can neither edit links nor delete the risk
    ro = _read_only_eng(client, org)
    assert client.patch(f"/api/vm/risk-links/{link['id']}", headers=ro, json={"hosts": []}).status_code in (403, 404)
    assert client.delete(f"/api/vm/risks/{risk['id']}", headers=ro).status_code == 403
    assert client.delete(f"/api/vm/risks/{risk['id']}", headers=org["h"]["other"]).status_code == 404
    # delete removes the risk and its links, logged
    assert client.delete(f"/api/vm/risks/{risk['id']}", headers=h).json()["links_removed"] == 1
    assert client.get("/api/vm/risks", headers=h).json()["risks"] == [] and db.query(RiskLink).count() == 0
    assert open_q() == 5
    assert db.query(ChangeLog).filter(ChangeLog.entity_type == "risk", ChangeLog.action.like("Deleted risk R-9%")).count() == 1


def test_tracker_detail_and_ticked_remediation_plan(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W2, "corp.csv", base_rows())
    for pid in ("100002", "100003"):
        client.post("/api/vm/fixflow", headers=h, json={"action": "track", "estate_ids": [corp], "host_type": "S", "plugin_id": pid})
    items = client.get("/api/vm/tracker?estates=CORP", headers=h).json()["items"]
    it = next(i for i in items if i["plugin_id"] == "100002")
    assert sorted(it["devices"]["open_devices"]) == ["srv1", "srv2"]
    out = client.patch(f"/api/vm/tracker/{it['id']}", headers=h, json={"solution": "Apply KB5001"}).json()
    assert out["solution"] == "Apply KB5001"
    ro = _read_only_eng(client, org)
    assert client.patch(f"/api/vm/tracker/{it['id']}", headers=ro, json={"solution": "x"}).status_code in (403, 404)

    def plan(q):
        r = client.get(f"/api/vm/exports/remediation-plan?estates=CORP{q}", headers=h)
        assert r.status_code == 200, r.text
        ws = load_workbook(io.BytesIO(r.content))["CORP"]
        return [row[0] for row in ws.iter_rows(min_row=2, values_only=True)]
    assert len(plan("")) == 4
    assert len(plan("&plugins=S:100002")) == 1
    assert len(plan("&plugins=S:100002,S:100003")) == 2
    assert plan("&plugins=D:100002") == []                    # host type must match


def test_search_sort_and_patch_drill(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W2, "corp.csv", base_rows())
    s = lambda body: client.post("/api/vm/search", headers=h, json={"estates": "CORP", **body}).json()
    ages = [i["age"] for i in s({"sort": "age"})["items"]]
    assert ages == sorted(ages)
    assert [i["age"] for i in s({"sort": "-age"})["items"]] == sorted(ages, reverse=True)
    assert [i["severity"] for i in s({"sort": "-severity"})["items"]][0] == "Low"
    g = s({"group_by": "assets", "sort": "-findings"})["items"]
    assert [x["findings"] for x in g] == sorted([x["findings"] for x in g], reverse=True)
    patch = s({"group_by": "patches"})["items"]
    chrome = next(p for p in patch if "chrome" in p["label"].lower())
    r = s({"chips": [{"field": "patch", "op": "eq", "value": chrome["key"]}]})
    assert r["total"] == chrome["findings"] == 1


def test_server_list_removal(client, org):
    h = _setup(client, org)
    eng = _read_only_eng(client, org, "CORP")
    msl = next(x for x in client.get("/api/vm/inventory/sources", headers=h).json() if x["kind"] == "master")
    assert client.delete(f"/api/vm/inventory/sources/{msl['id']}", headers=eng).status_code == 403
    assert client.delete(f"/api/vm/inventory/sources/{msl['id']}", headers=org["h"]["other"]).status_code == 404
    assert client.delete(f"/api/vm/inventory/sources/{msl['id']}", headers=h).status_code == 200
    assert all(x["kind"] != "master" for x in client.get("/api/vm/inventory/sources", headers=h).json())
    assert client.get("/api/vm/lookup?q=opsappsql01", headers=h).json()["results"][0]["servers"] == []


def test_fixed_count_by(client, org):
    h = org["h"]["admin"]
    weekly(client, h, "2026-10-23", "corp.csv", [r for r in base_rows() if r["definition.id"] != "100005"])
    weekly(client, h, W2, "corp.csv", [r for r in base_rows() if r["definition.id"] != "100002"])
    f = lambda c: client.get(f"/api/vm/fixed?estates=CORP&period=all&count={c}", headers=h).json()["total"]
    assert f("findings") == 3 and f("plugins") == 2 and f("assets") == 3   # 100002 on srv1+srv2, 100005 on dsk1
    assert client.get("/api/vm/fixed?estates=CORP&count=bogus", headers=h).status_code == 422
