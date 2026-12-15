"""Unit tests of the pure Vulnerability Manager engines against spec rules."""
from datetime import date

import pytest

from app.services.vm import detection, patch_groups, risk_rules, scan_health, scoring, tracker_math
from app.services.vm import tenable_csv as tc


def test_age_start_rules():
    d = date(2026, 10, 30)
    assert scoring.first_active_date(date(2026, 9, 1), date(2026, 10, 1), d, None) == date(2026, 10, 1)   # resurfaced later
    assert scoring.first_active_date(date(2026, 9, 1), date(2026, 8, 1), d, None) == date(2026, 9, 1)
    assert scoring.first_active_date(None, None, d, 10) == date(2026, 10, 20)                           # day - age
    assert scoring.first_active_date(None, None, d, None) is None


@pytest.mark.parametrize("sev,cvss,epss,want", [
    ("Critical", 1, 0, "P1"), ("Low", 9.0, 0, "P1"), ("High", 0, 0, "P2"),
    ("Low", 1, 0, "P4"), ("Low", 1, 0.5, "P2"), ("Medium", 7, 0, "P3"),
    ("Medium", 1, 0.1, "P3"), ("Medium", 6.9, 0.09, "P4"), ("Low", 8.9, 0.3, "P4")])
def test_priority_tiers(sev, cvss, epss, want):
    assert scoring.priority(sev, cvss, epss) == want


def test_matrix_buckets():
    assert [scoring.matrix_bucket(a) for a in (0, 7, 8, 14, 15, 30, 31, 60, 61, 90, 91, 180, 181)] == \
        ["0-7", "0-7", "8-14", "8-14", "15-30", "15-30", "31-60", "31-60", "61-90", "61-90", "91-180", "91-180", "181+"]


def test_tenable_buckets():
    assert scoring.tenable_bucket(90) == "61-90" and scoring.tenable_bucket(91) == "90+ Days"


def test_week_key_monday():
    assert scoring.week_key(date(2026, 11, 1)) == date(2026, 10, 26)   # Sunday -> Monday before
    assert scoring.week_key(date(2026, 10, 26)) == date(2026, 10, 26)


# ── host naming / type (spec 4.3) ─────────────────────────────────────────
def test_machine_name_rules():
    assert tc.machine_name({"asset.netbios_name": "CORP\\web01"}) == "WEB01"
    assert tc.machine_name({"asset.netbios_name": "192.0.2.5", "asset.name": "db1.corp.example"}) == "db1"
    assert tc.machine_name({"asset.display_ipv4_address": "192.0.2.9"}) == "192.0.2.9"
    assert tc.machine_name({}, 7) == "asset-7"


@pytest.mark.parametrize("tags,os_name,want", [
    ('[{"category":"HostType","value":"Server"}]', "", "S"),
    ('[{"category":"Host Type","value":"EUC Laptop"}]', "", "D"),
    ('[{"category":"Host Type","value":"Printer"}]', "Windows Server", "O"),
    ("", "Microsoft Windows Server 2022", "S"), ("", "Microsoft Windows 10 Pro", "D"),
    ("", "Mac OS X 14", "D"), ("", "Cisco IOS", "O")])
def test_host_type(tags, os_name, want):
    assert tc.host_type({"asset.tags": tags, "asset.operating_system": os_name}) == want


def test_device_key():
    assert tc.device_key("WEB01.corp.example") == "web01" and tc.device_key("192.0.2.4") == "192.0.2.4"


# ── estate detection (spec 4.4) ───────────────────────────────────────────
ESTATES = [detection.EstateRef("e-apps", "APPS", 0, ["apps"]), detection.EstateRef("e-ops", "OPS", 1, ["ops", "systems", "systems operations"]),
           detection.EstateRef("e-rnd", "RND", 2, ["rnd", "research"]), detection.EstateRef("e-corp", "CORP", 3, ["corp", "field"]),
           detection.EstateRef("e-corpx", "CORPX", 4, ["corpx", "edge"])]


def test_filename_detection_corpx_before_corp():
    assert detection.by_filename("Field Operations Edge weekly.csv", ESTATES).code == "CORPX"
    assert detection.by_filename("field_export.csv", ESTATES).code == "CORP"
    assert detection.by_filename("apps.csv", ESTATES).code == "APPS"
    assert detection.by_filename("export.csv", ESTATES) is None


def test_content_detection_and_outcomes():
    ids = [f"a{i}" for i in range(10)]
    est = [detection.EstateRef(e.id, e.code, e.sort_order, e.filename_hints) for e in ESTATES]
    est[1].fingerprint = {detection.fnv1a32(i) for i in ids[:4]}     # 40% OPS
    assert detection.detect("field.csv", ids, est)["method"] == "assets-not-name"
    assert detection.detect("ops.csv", ids, est)["method"] == "assets"
    est[1].fingerprint = {detection.fnv1a32(i) for i in ids[:2]}     # 20% < 30%
    r = detection.detect("field.csv", ids, est)
    assert r["method"] == "name" and r["estate_code"] == "CORP"
    assert detection.detect("x.csv", ids, est)["method"] == "none"


def test_keep_from():
    assert detection.keep_from(date(2026, 10, 30), None) == date(2026, 8, 31)
    assert detection.keep_from(date(2026, 10, 30), date(2026, 10, 23)) == date(2026, 10, 9)


def test_blockers_and_warnings():
    det = {"method": "assets", "estate_id": "e1", "content_estate_code": "OPS"}
    stats = {"rows": 10, "by_severity": {"High": 10}, "has_state_column": 1, "fixed_rows": 10, "open_active_new": 0}
    w, b = detection.checks(stats, detection=det, chosen_estate_id="e2", confirm_override=False, confirm_no_open=False,
                            existing_same_week=True, latest_week=date(2026, 11, 6), week_ending=date(2026, 10, 30))
    assert any("differs from the content match" in x for x in b) and any("Last Fixed" in x for x in b)
    assert any("same severity" in x for x in w) and any("replaces" in x for x in w) and any("older" in x for x in w)
    _, b = detection.checks(stats, detection=det, chosen_estate_id="e2", confirm_override=True, confirm_no_open=True,
                            existing_same_week=False, latest_week=None, week_ending=date(2026, 10, 30))
    assert b == []


# ── scan health (spec 6.9) ────────────────────────────────────────────────
AS_OF = date(2026, 10, 30)


def p(pid, days_ago, state="A"):
    return {"pid": pid, "seen": date.fromordinal(AS_OF.toordinal() - days_ago), "first": None, "state": state}


@pytest.mark.parametrize("plugins,last_auth,want", [
    ([p("141118", 2)], None, "Healthy"),
    ([p("141118", 2), p("117885", 3)], None, "Partly scanned"),
    ([p("104410", 2)], None, "Credentials failing"),
    ([p("110723", 2)], None, "No credentials"),
    ([], None, "Not scanned recently"),
    ([p("141118", 30)], None, "Not scanned recently"),
    ([p("110723", 2)], date(2026, 10, 28), "Healthy"),          # agent-authenticated (APPS case)
    ([p("104410", 20), p("141118", 2)], None, "Healthy"),        # failure older than 14 d
    ([p("141118", 2, "F")], None, "Not scanned recently"),      # Fixed rows ignored
])
def test_scan_health_classification(plugins, last_auth, want):
    assert scan_health.classify(plugins, last_auth, AS_OF)[0] == want


def test_scan_health_reasons():
    out = ("Nessus was unable to log into the following host\nProtocol : SMB\nPort : 445\n"
           "User : 'fgcorp.example.com\\svcNessus'\nUser : 'firstplc\\svcnessus'\n"
           "Failed to authenticate using the supplied credentials.")
    r = scan_health.reason("104410", out)
    assert r.startswith("SMB 445: 2 accounts rejected (fgcorp\\svcNessus, firstplc\\svcnessus)")
    assert "Failed to authenticate" in r
    assert scan_health.reason("141118", "Protocol : SMB\nPort : 445\nUser : 'corp\\svc'") == "Logged in as corp\\svc over SMB 445"
    assert scan_health.reason("110723", "No credentials were provided.\nmore") == "No credentials were provided."


# ── tracker maths (spec 6.8) ──────────────────────────────────────────────
def test_tracker_thresholds():
    assert tracker_math.threshold(99) == 0.10 and tracker_math.threshold(100) == 0.075
    assert tracker_math.threshold(200) == 0.075 and tracker_math.threshold(201) == 0.05


def test_tracker_device_state_text():
    ds = tracker_math.device_state({f"d{i}" for i in range(50)}, {f"d{i}" for i in range(46)} | {"x1", "x2"})
    assert (ds.start, ds.fixed, ds.still_open_from_start, ds.new_since_start, ds.open_now) == (50, 4, 46, 2, 48)


def test_tracker_status_rules():
    wk = date(2026, 10, 30)
    zero = tracker_math.device_state({"a", "b"}, set())
    assert tracker_math.next_status("Open", zero, wk, None) == ("Remediated", False)
    start = {f"d{i}" for i in range(50)}
    few = tracker_math.device_state(start, {"d1", "d2", "d3", "d4"})       # 4 < 5 (10% of 50)
    assert tracker_math.next_status("In Progress", few, wk, None) == ("Remediated", True)
    five = tracker_math.device_state(start, {f"d{i}" for i in range(5)})  # 5 is not < 5
    assert tracker_math.next_status("Open", five, wk, None) == ("Open", False)
    assert tracker_math.next_status("Remediated", five, wk, None, was_mostly_fixed=True) == ("Open", False)
    assert tracker_math.next_status("Remediated", five, wk, date(2026, 10, 25)) == ("Remediated", False)
    assert tracker_math.next_status("Remediated", five, wk, date(2026, 10, 20)) == ("Open", False)


# ── risk register + patches ───────────────────────────────────────────────
def test_risk_acceptance_and_review():
    assert risk_rules.is_acceptance("Accept") and risk_rules.is_acceptance("Tolerate")
    assert not risk_rules.is_acceptance("Treat") and not risk_rules.is_acceptance(None)
    calc = risk_rules.calculated({"last_reviewed": "2026-01-01", "review_period": "6 months"}, date(2026, 10, 30))
    assert calc == {"days_since_review": 302, "needs_review": True}


def test_risk_paste_with_and_without_header():
    hdr = "Risk ID\tDate logged\tRisk Type\tResponse\n"
    rows = risk_rules.parse_pasted(hdr + "R-1\t2026-01-01\tCyber\tAccept\n")
    assert rows == [{"risk_id": "R-1", "date_logged": "2026-01-01", "risk_type": "Cyber", "response": "Accept"}]
    rows = risk_rules.parse_pasted("R-2\t2026-02-01\tCyber\n")
    assert rows[0]["risk_id"] == "R-2" and rows[0]["risk_type"] == "Cyber"


@pytest.mark.parametrize("name,want", [
    ("Google Chrome < 130.0.6723.69 Multiple Vulnerabilities", "Google Chrome update"),
    ("Microsoft Edge (Chromium) < 129.0.2792.89 Multiple Vulnerabilities", "Microsoft Edge update"),
    ("KB5044284: Windows 11 version 24H2 Security Update (October 2026)", "Windows monthly security updates"),
    ("Security Updates for Microsoft Office Products C2R (October 2026)", "Microsoft Office C2R updates"),
    ("Ubuntu 22.04 LTS : Linux kernel vulnerabilities (USN-7000-1)", "Ubuntu OS updates"),
    ("SSL Certificate Cannot Be Trusted", "SSL / TLS certificates"),
    ("Apache Tomcat 9.0.x < 9.0.96 Multiple Vulnerabilities", "Apache Tomcat 9.0.x")])
def test_patch_groups(name, want):
    assert patch_groups.patch_key(name) == want
