"""P6: downloads (real values, scope, formula-injection safety), saved searches, ideas."""
import io
import zipfile

from openpyxl import load_workbook

from app.services.vm.exports import safe
from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import csv_bytes, finding, host

W1, W2 = "2026-10-23", "2026-10-30"


def _rows():
    s1, s2, d1 = host("srv1"), host("srv2"), host("lap1", "desktop")
    return [finding("f1", s1, "100001", "Critical", first="2026-07-01"),
            finding("f2", s1, "100002", "High", first="2026-10-20", name="=HYPERLINK(\"http://x.example\",\"y\")"),
            finding("f3", s2, "100003", "Medium", first="2026-09-01"),
            finding("f4", d1, "100004", "Critical", first="2026-06-01", kev="true"),
            finding("f5", s2, "100005", "Low", state="FIXED", first="2026-08-01", fixed="2026-10-25")]


def _xlsx(r):
    assert r.status_code == 200, r.text[:300]
    assert r.headers["content-type"].startswith("application/vnd.openxmlformats-officedocument.spreadsheetml")
    assert "attachment" in r.headers["content-disposition"]
    return load_workbook(io.BytesIO(r.content))


def _values(ws):
    return [[c.value for c in row] for row in ws.iter_rows()]


def test_safe_neutralises_formulas():
    for v in ("=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"):
        assert safe(v).startswith("'")
    assert safe("srv1") == "srv1" and safe(5) == 5 and safe(None) is None


def test_vulnerability_exports_use_real_values_and_are_injection_safe(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W1, "corp.csv", _rows())
    weekly(client, h, W1, "rnd.csv", [finding("r1", host("rs1"), "100001", "High", first="2026-10-01")])
    wb = _xlsx(client.post("/api/vm/exports/vulnerabilities", headers=h, json={"estates": "CORP"}))
    assets = _values(wb.worksheets[0])
    assert assets[0][:4] == ["Asset", "IP Address", "# Vulns", "Vulnerabilities to Remediate"]
    by_asset = {r[0]: r for r in assets[1:]}
    assert set(by_asset) == {"SRV1", "SRV2", "LAP1"} and by_asset["SRV1"][2] == 2
    assert by_asset["SRV1"][3].splitlines()[0].startswith("100001")          # higher priority first
    names = [r[7] for r in _values(wb["Findings"])[1:]]
    assert any(n.startswith("'=HYPERLINK") for n in names)                   # stored as text, not a formula
    assert not any(isinstance(n, str) and n.startswith("=") for row in _values(wb["Findings"]) for n in row
                   if isinstance(n, str))
    # several estates: one workbook per estate in a zip; ticked rows only
    r = client.post("/api/vm/exports/vulnerabilities", headers=h, json={})
    assert r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert sorted(n.split("-vulnerabilities-")[1].split("-")[0] for n in z.namelist()) == \
        ["apps", "corp", "corpx", "ops", "rnd"]
    one = client.post("/api/vm/search", headers=h, json={"estates": "CORP"}).json()["items"][0]["id"]
    wb = _xlsx(client.post("/api/vm/exports/vulnerabilities", headers=h,
                           json={"estates": "CORP", "finding_ids": [one], "layout": "sheets"}))
    assert sum(r[2] for r in _values(wb.worksheets[0])[1:]) == 1


def test_lists_csvs_and_decks(client, org):
    h, corp = org["h"]["admin"], org["estates"]["CORP"]
    weekly(client, h, W1, "corp.csv", _rows())
    weekly(client, h, W2, "corp.csv", _rows()[:3])
    client.post("/api/vm/fixflow", headers=h, json={"action": "send_it", "estate_ids": [corp], "host_type": "D",
                                                     "plugin_id": "100004"})
    client.post("/api/vm/risks", headers=h, json={"fields": {"risk_id": "R-1", "response": "Accept",
                                                             "description": "@cmd|' /C calc'!A0"}})
    for kind in ("high_priority", "high_impact", "both", "it_team"):
        _xlsx(client.get(f"/api/vm/exports/asset-lists?estates=CORP&kind={kind}", headers=h))
    wb = _xlsx(client.get("/api/vm/exports/asset-lists?estates=CORP&kind=it_team&severity=Critical", headers=h))
    assert [r[0] for r in _values(wb.worksheets[0])[1:]] == []                  # LAP1 not in the W2 upload
    wb = _xlsx(client.get("/api/vm/exports/tracker?estates=CORP", headers=h))
    assert _values(wb["Remediation tracker"])[1][2] == "100004"
    wb = _xlsx(client.get("/api/vm/exports/risks", headers=h))
    reg = _values(wb["Risk register"])
    assert reg[0][0] == "Risk ID" and reg[1][0] == "R-1" and reg[1][6].startswith("'@")
    _xlsx(client.get("/api/vm/exports/critical-high-by-age?estates=CORP", headers=h))
    _xlsx(client.get("/api/vm/exports/remediation-plan?estates=CORP", headers=h))
    wb = _xlsx(client.get("/api/vm/exports/progress-review?estates=CORP&period=30d", headers=h))
    assert wb.sheetnames[:3] == ["Summary", "Weekly trend", "Fixed by week"] and "CORP open" in wb.sheetnames
    _xlsx(client.get("/api/vm/exports/exclusions?estates=CORP", headers=h))
    r = client.get("/api/vm/exports/history.csv?estates=CORP", headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.content.decode("utf-8-sig").splitlines()
    assert lines[0].startswith("Estate,Week ending") and len(lines) == 3
    assert "vulnerability-history-corp" in r.headers["content-disposition"]
    assert client.get("/api/vm/exports/scan-health.csv", headers=h).status_code == 200
    from pptx import Presentation
    for kind in ("weekly", "service", "both"):
        r = client.get(f"/api/vm/exports/deck?kind={kind}&estates=CORP&period=30d", headers=h)
        assert r.status_code == 200, r.text[:300]
        prs = Presentation(io.BytesIO(r.content))
        texts = " ".join(sh.text_frame.text for s in prs.slides for sh in s.shapes if sh.has_text_frame)
        assert "Field Operations" in texts or "CORP" in texts
    assert len(Presentation(io.BytesIO(client.get("/api/vm/exports/deck?kind=weekly&estates=CORP",
                                                  headers=h).content)).slides) == 4   # title, overview, D, S
    assert client.get("/api/vm/exports/deck?estates=APPS", headers=h).status_code == 422   # no uploads


def test_exports_respect_scope(client, db, org):
    from app.models.vm import UserEstateAccess
    h = org["h"]["admin"]
    weekly(client, h, W1, "corp.csv", _rows())
    weekly(client, h, W1, "rnd.csv", [finding("r1", host("rs1"), "100001", "High")])
    other = org["h"]["other"]
    r = client.post("/api/vm/exports/vulnerabilities", headers=other, json={"estates": "CORP"})
    assert r.status_code == 404                                              # CORP is not in the other organisation
    eng = org["users"]["eng"]
    db.add(UserEstateAccess(tenant_id=org["tenant"].id, user_id=eng.id, estate_id=org["estates"]["RND"], access="read"))
    db.commit()
    wb = _xlsx(client.post("/api/vm/exports/vulnerabilities", headers=org["h"]["eng"], json={}))
    assert {r[4] for r in _values(wb.worksheets[0])[1:]} == {"RND"}            # only the granted estate
    log = client.get("/api/vm/uploads", headers=h)
    assert log.status_code == 200


def test_saved_searches_shared_with_edit_rules(client, org):
    a, e, o = org["h"]["admin"], org["h"]["eng"], org["h"]["other"]
    q = {"q": "srv", "chips": [{"field": "severity", "op": "eq", "value": "Critical"}], "group_by": "assets",
         "evil": "x"}
    s = client.post("/api/vm/saved-searches", headers=e, json={"name": "Critical servers", "query": q})
    assert s.status_code == 201 and "evil" not in s.json()["query"]
    sid = s.json()["id"]
    assert client.post("/api/vm/saved-searches", headers=a, json={"name": "Critical servers", "query": {}}).status_code == 409
    listed = client.get("/api/vm/saved-searches", headers=a).json()["items"]
    assert [x["name"] for x in listed] == ["Critical servers"] and listed[0]["created_by"] == "Eve Engineer"
    assert client.get("/api/vm/saved-searches", headers=o).json()["items"] == []
    assert client.put(f"/api/vm/saved-searches/{sid}", headers=o, json={"name": "x", "query": {}}).status_code == 404
    r = client.put(f"/api/vm/saved-searches/{sid}", headers=a, json={"name": "Critical servers v2", "query": q})
    assert r.status_code == 200 and r.json()["updated_by"] == "Ada Admin"
    s2 = client.post("/api/vm/saved-searches", headers=a, json={"name": "Admin view", "query": {}}).json()
    assert client.delete(f"/api/vm/saved-searches/{s2['id']}", headers=e).status_code == 403
    assert client.delete(f"/api/vm/saved-searches/{sid}", headers=e).status_code == 200


def test_ideas_board_with_history(client, org):
    a, e, o = org["h"]["admin"], org["h"]["eng"], org["h"]["other"]
    i = client.post("/api/vm/ideas", headers=e, json={"title": "Show KEV first", "body": "On the home page"}).json()
    assert i["n"] == 1 and i["status"] == "New"
    assert client.patch(f"/api/vm/ideas/{i['id']}", headers=a, json={"status": "Planned"}).status_code == 200
    assert client.patch(f"/api/vm/ideas/{i['id']}", headers=a, json={"status": "Maybe"}).status_code == 422
    assert client.patch(f"/api/vm/ideas/{i['id']}", headers=o, json={"status": "Done"}).status_code == 404
    hist = client.get(f"/api/vm/ideas/{i['id']}/history", headers=e).json()["log"]
    assert [x["by"] for x in hist] == ["Eve Engineer", "Ada Admin"] and "Planned" in hist[1]["what"]
    board = client.get("/api/vm/ideas", headers=a).json()
    assert board["items"][0]["status"] == "Planned" and "Done" in board["statuses"]
    assert client.get("/api/vm/ideas", headers=o).json()["items"] == []
    a2 = client.post("/api/vm/ideas", headers=a, json={"title": "Admin idea"}).json()
    assert client.delete(f"/api/vm/ideas/{a2['id']}", headers=e).status_code == 403
    assert client.delete(f"/api/vm/ideas/{i['id']}", headers=e).status_code == 200
