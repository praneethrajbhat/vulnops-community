"""Addendum 1 §2: multi-field Server Lookup (semantics, merging, scope, Excel)."""
import io

from openpyxl import Workbook, load_workbook

from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host

W = "2026-10-30"


def _host(name, os_name, kind="server", owner="Bus"):
    h = host(name, kind, owner=owner)
    h["asset.operating_system"] = os_name
    return h


def _msl() -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Master"
    ws.append(["Domain", "Server Name", "Server Role", "Server IP Address", "Service", "Service Owner",
               "Operating System", "Business", "Division", "Location", "Patch Group", "New Patch Group",
               "Physical / Virtual", "SQL"])
    ws.append(["corp", "opsappSQL01", "Database", "198.51.100.10", "Payroll", "Dana Owner",
               "Windows Server 2012 R2", "Research Division", "Rail Ops", "Leeds", "PG-A", "PG-B", "Virtual", "SQL 2014"])
    ws.append(["corp", "OPSAPP02", "App", "198.51.100.11", "Billing", "", "Red Hat Linux 8", "Research Division",
               "Rail Ops", "Leeds", "PG-A", "", "Virtual", ""])
    ws.append(["corp", "fieldweb1", "Web", "198.51.100.12", "Tickets", "Sam Lead", "Ubuntu Linux 22.04", "Field Operations",
               "Bus", "Manchester", "PG-C", "", "Physical", ""])
    ws.append(["corp", "MYSTERY1", "Batch", "198.51.100.13", "Misc", "Lee", "Linux", "Unknown Co", "", "", "", "",
               "", ""])
    so = wb.create_sheet("Service Owners")
    so.append(["Domain", "Service", "Service Owner"])
    so.append(["corp", "Billing", "Bea Billing"])
    aws = wb.create_sheet("AWS Data")
    aws.append(["Name", "State", "Instance ID", "Private IP", "Account", "Region", "Instance Type", "OS"])
    aws.append(["opsapp02", "running", "i-0aaa111bbb222ccc3", "10.0.0.5", "rail-prod", "eu-west-2", "t3.large",
                "Linux"])
    dc = wb.create_sheet("Decomissioned")
    dc.append(["Server Name", "IP"])
    dc.append(["OLDBOX9", "198.51.100.99"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _setup(client, org):
    h = org["h"]["admin"]
    weekly(client, h, W, "rnd.csv", [
        finding("r1", _host("opsappsql01", "Microsoft Windows Server 2012 R2"), "100001"),
        finding("r2", _host("raillinux1", "Red Hat Enterprise Linux 8"), "100002"),
        finding("r3", _host("raildesk1", "Microsoft Windows 11", "desktop"), "100003")])
    weekly(client, h, W, "corp.csv", [
        finding("b1", _host("buslinux2", "Ubuntu Linux 22.04"), "100004"),
        finding("b2", _host("sqlbox", "Windows Server 2019"), "100005")])
    files = {"file": ("msl.xlsx", _msl(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}
    assert client.post("/api/vm/inventory/import", headers=h, data={"kind": "master"}, files=files).status_code == 200
    return h


def _s(client, h, q, **kw):
    r = client.get("/api/vm/lookup/search", headers=h, params={"q": q, **kw})
    assert r.status_code == 200, r.text
    return r.json()["searches"]


def names(res):
    return sorted(d["key"] for d in res["devices"])


def test_acceptance_cases(client, org):
    h = _setup(client, org)
    linux = _s(client, h, "linux")[0]
    assert names(linux) == ["buslinux2", "fieldweb1", "mystery1", "opsapp02", "raillinux1"]
    assert all("OS" in d["matched_on"] for d in linux["devices"])
    rnd_linux = _s(client, h, "rnd linux")[0]                     # AND: RND estate (Tenable or Business) + Linux
    assert names(rnd_linux) == ["opsapp02", "raillinux1"]
    assert "Tenant" in next(d for d in rnd_linux["devices"] if d["key"] == "raillinux1")["matched_on"]
    sql = _s(client, h, "sql")[0]                               # 3 chars: start of a word/segment only
    assert names(sql) == ["opsappsql01", "sqlbox"]
    assert names(_s(client, h, "windows 2012")[0]) == ["opsappsql01"]
    owner = _s(client, h, "Bea Billing")[0]                    # owner from the Service Owners sheet
    assert names(owner) == ["opsapp02"] and "Owner" in owner["devices"][0]["matched_on"]
    wild = _s(client, h, "opsapp*")[0]
    assert names(wild) == ["opsapp02", "opsappsql01"]
    aws = _s(client, h, "aws")[0]
    assert names(aws) == ["opsapp02"] and "AWS" in aws["devices"][0]["matched_on"]
    assert names(_s(client, h, "rail-prod eu-west")[0]) == ["opsapp02"]
    # merged record: Tenable + MSL for opsappsql01 (same short name), AWS + MSL for opsapp02
    d = next(x for x in _s(client, h, "opsappsql01")[0]["devices"])
    assert d["sources"] == ["Master Server List", "Tenable"] and d["estates"] == ["RND"]
    # exact host name, IP and FQDN are flagged for the device card
    assert _s(client, h, "opsappsql01")[0]["exact"] == "opsappsql01"
    assert _s(client, h, "198.51.100.12")[0]["exact"] == "fieldweb1"
    assert _s(client, h, "buslinux2.corp.example")[0]["exact"] == "buslinux2"
    # decommissioned list is searchable by name and IP
    assert names(_s(client, h, "oldbox9")[0]) == ["oldbox9"] and names(_s(client, h, "198.51.100.99")[0]) == ["oldbox9"]
    # several searches at once; lone * lists everything; minimum length
    multi = _s(client, h, "linux; aws\nopsapp*")
    assert [m["query"] for m in multi] == ["linux", "aws", "opsapp*"]
    assert _s(client, h, "*")[0]["total"] >= 9
    assert client.get("/api/vm/lookup/search", headers=h, params={"q": "ab"}).status_code == 422
    # host-type filter: desktops only
    assert names(_s(client, h, "*", host_type="D")[0]) == ["raildesk1"]


def test_short_terms_do_not_match_inside_words(client, org):
    h = _setup(client, org)
    # 'app' (3 chars) matches the role "App" (start of a field) but not "opsapp02" mid-word
    hit = _s(client, h, "app")[0]
    assert names(hit) == ["opsapp02"] and hit["devices"][0]["matched_on"] == ["Role"]
    assert names(_s(client, h, "ail")[0]) == []                 # not inside "Rail"/"raillinux1"
    assert "raillinux1" in names(_s(client, h, "aillin")[0])    # 4+ chars: anywhere


def test_scope_and_isolation(client, db, org):
    h = _setup(client, org)
    from app.models.vm import UserEstateAccess
    eng = org["users"]["eng"]
    db.add(UserEstateAccess(tenant_id=org["tenant"].id, user_id=eng.id, estate_id=org["estates"]["CORP"], access="read"))
    db.commit()
    e = org["h"]["eng"]
    got = names(_s(client, e, "*")[0])
    # CORP Tenable assets + MSL rows whose Business is Field Operations; no RND, no estate-less inventory, no AWS
    assert got == ["buslinux2", "fieldweb1", "sqlbox"]
    assert _s(client, org["h"]["other"], "*")[0]["total"] == 0
    assert _s(client, org["h"]["other"], "linux")[0]["total"] == 0


def test_lookup_excel(client, org):
    h = _setup(client, org)
    r = client.get("/api/vm/exports/lookup", headers=h, params={"q": "linux, aws"})
    assert r.status_code == 200
    wb = load_workbook(io.BytesIO(r.content))
    assert len(wb.sheetnames) == 2
    rows = [[c.value for c in row] for row in wb.worksheets[0].iter_rows()]
    assert rows[0][-1] == "Matched on" and len(rows) == 6
