"""Addendum 1 §3: CVE lists (read 20,000, store 8,000 chars), optional columns,
VPR / EPSS / last authenticated scan mapping, CVE empty-state message."""
import csv
import io

from app.models.vm import VmPlugin, VmUpload
from app.services.vm import ingest
from tests.vm.conftest import upload, weekly
from tests.vm.tenable_fixtures import COLUMNS, csv_bytes, finding, host

W = "2026-10-30"
NOTICE = "The latest uploads for these tenants have no CVE column"


def _long_cves(n):
    return ", ".join(f"CVE-2026-{10000 + i}" for i in range(n))


def test_long_cve_lists_are_kept_and_searchable(client, db, org):
    h = org["h"]["admin"]
    medium, huge = _long_cves(480), _long_cves(1250)            # ~7,700 (kept whole) and ~20,000 characters
    rows = [dict(finding("a", host("srv1"), "100001", "High"), **{"definition.cve": medium}),
            dict(finding("b", host("srv2"), "100002", "High"), **{"definition.cve": huge})]
    b, c = weekly(client, h, W, "corp.csv", rows)
    db.expire_all()
    p1 = db.query(VmPlugin).filter(VmPlugin.plugin_id == "100001").one()
    p2 = db.query(VmPlugin).filter(VmPlugin.plugin_id == "100002").one()
    assert p1.cves == medium and len(medium) > 400                 # was cut at 400 before
    assert len(p2.cves) <= 8000 and p2.cves == huge[:len(p2.cves)] and p2.cves.endswith(("0", "1", "2", "3", "4",
                                                                                          "5", "6", "7", "8", "9"))
    up = db.query(VmUpload).filter(VmUpload.estate_id == org["estates"]["CORP"]).one()
    assert any("more than 8,000 characters of CVEs" in w for w in up.warnings)
    # a CVE beyond the old 400-character limit is found by free text and by a chip
    r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "q": "CVE-2026-10450"}).json()
    assert r["total"] == 2 and "notice" not in r
    r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "chips": [
        {"field": "cve", "op": "contains", "value": "CVE-2026-10470"}]}).json()
    assert r["total"] == 2
    # CVE data present but no match: a normal zero result, not the missing-column message
    r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "q": "CVE-1999-0001"}).json()
    assert r["total"] == 0 and "notice" not in r


def test_no_cve_column_gives_the_explanation(client, db, org):
    h = org["h"]["admin"]
    cols = [c for c in COLUMNS if c != "definition.cve"]
    b = upload(client, h, W, [("rnd.csv", csv_bytes([finding("x", host("rs1"), "100003")], cols))], commit=False)
    assert any("No definition.cve column" in w for w in b["items"][0]["warnings"])
    assert client.post(f"/api/vm/uploads/batches/{b['id']}/commit", headers=h).json()["status"] == "saved"
    r = client.post("/api/vm/search", headers=h, json={"estates": "RND", "q": "CVE-2026-0001"}).json()
    assert r["total"] == 0 and NOTICE in r["notice"] and r["cve_data"] is False
    r = client.post("/api/vm/search", headers=h, json={"estates": "RND", "chips": [
        {"field": "cve", "op": "contains", "value": "CVE"}]}).json()
    assert NOTICE in r["notice"]
    r = client.post("/api/vm/search", headers=h, json={"estates": "RND", "q": "nothing-like-this"}).json()
    assert r["total"] == 0 and "notice" not in r                 # not a CVE search


def test_minimal_export_with_optional_columns_only(tmp_path):
    """Only the columns the owner's exports carry; no risk_modified, solution, description, output, family."""
    cols = ["id", "state", "severity", "definition.id", "definition.name", "definition.cve", "definition.vpr.score",
            "definition.epss.score", "asset.id", "asset.name", "asset.display_ipv4_address", "asset.operating_system",
            "asset.tags", "asset.last_authenticated_scan_time", "first_observed", "last_seen"]
    row = finding("m1", host("srv7"), "100007", "Critical", epss="0.42", first="2026-09-01")
    row["definition.vpr.score"] = "8.9"
    p = tmp_path / "x.csv"
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    w.writerow(row)
    p.write_text(buf.getvalue())
    st = ingest.parse_weekly(str(p))
    pl = st["plugins"]["100007"]
    assert pl["vpr"] == 8.9 and pl["epss"] == 0.42 and pl["cves"] == "CVE-2026-0001"
    a = next(iter(st["assets"].values()))
    assert a["last_auth"] == "2026-10-27"
    f = st["findings"][0]
    assert f[7] == "2026-10-30" and f[10] is None                   # last_seen; risk_modified absent
    assert st["stats"]["rows"] == 1 and st["stats"]["has_cve_column"] == 1


def test_epss_and_auth_scan_feed_priority_and_coverage(client, org):
    h = org["h"]["admin"]
    hi = host("srvp")
    weekly(client, h, W, "corp.csv", [finding("p", hi, "100008", "Medium", cvss="7.5", epss="0.5", first="2026-10-20")])
    r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "q": "srvp"}).json()["items"][0]
    assert r["epss"] == 0.5 and r["last_auth_scan"] == "2026-10-27"
    r = client.post("/api/vm/search", headers=h, json={"estates": "CORP", "chips": [
        {"field": "epss_pct", "op": "gte", "value": "40"}, {"field": "vpr", "op": "gte", "value": "5"}]}).json()
    assert r["total"] == 1


def test_refresh_plugin_cves_only_extends_old_cuts(client, db, org, tmp_path, capsys):
    import importlib.util
    from pathlib import Path
    h = org["h"]["admin"]
    longl = _long_cves(100)
    rows = [dict(finding("a", host("srv1"), "100001"), **{"definition.cve": longl}),
            dict(finding("b", host("srv2"), "100002"), **{"definition.cve": "CVE-2026-1"}),
            dict(finding("c", host("srv3"), "100003"), **{"definition.cve": ""})]
    weekly(client, h, W, "corp.csv", rows)
    db.expire_all()
    p1 = db.query(VmPlugin).filter(VmPlugin.plugin_id == "100001").one()
    p1.cves = longl[:400]                                        # simulate the old 400-character cut
    p2 = db.query(VmPlugin).filter(VmPlugin.plugin_id == "100002").one()
    p2.cves = "CVE-2020-9999"                                    # different list: must be left alone
    db.commit()
    f = tmp_path / "corp.csv"
    rows[2]["definition.cve"] = "CVE-2026-7777"                  # plugin without stored CVEs: never added
    f.write_bytes(csv_bytes(rows))
    spec = importlib.util.spec_from_file_location(
        "rc", Path(__file__).resolve().parents[2] / "scripts" / "vm_refresh_plugin_cves.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    args = ["--tenant-id", org["tenant"].id, "--user", org["users"]["admin"].email, str(f)]
    assert m.main(args) == 0 and "dry run" in capsys.readouterr().out
    db.expire_all()
    assert db.query(VmPlugin).filter(VmPlugin.plugin_id == "100001").one().cves == longl[:400]
    assert m.main(args + ["--apply"]) == 0
    db.expire_all()
    got = {p.plugin_id: p.cves for p in db.query(VmPlugin).filter(VmPlugin.tenant_id == org["tenant"].id)}
    assert got["100001"] == longl and got["100002"] == "CVE-2020-9999" and got["100003"] in ("", None)
