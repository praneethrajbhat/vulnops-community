"""Downloads (spec section 9 and 8.2): Excel lists, CSVs, ZIPs, PowerPoint decks.

Every file is built from the same scoped calculations the pages use (the
endpoint functions are called directly), so a download always matches what
the user sees and never includes an estate outside their access. Each
download is recorded in the change log.
"""
from collections import Counter, defaultdict
from datetime import date
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from openpyxl import Workbook
from pydantic import BaseModel

from app.api.vm import findings as F
from app.api.vm import scanhealth_inventory as SH
from app.api.vm import workflow as WF
from app.services.security.http_headers import content_disposition
from app.services.vm import analysis, derived, exports as X, risk_rules, scoring
from app.models.vuln_tracker import TrackerEntry
from app.services.vm.scope import VmCtx, vm_context

router = APIRouter(prefix="/exports", tags=["Vulnerability Manager"])

HT_NAME = {"S": "Servers", "D": "Desktops", "O": "Others"}


def _file(ctx: VmCtx, data: bytes, name: str, media: str, what: str, estates: list) -> Response:
    ctx.log("export", ctx.tenant_id, f"Downloaded {what}", file=name, estates=[e.code for e in estates])
    ctx.db.commit()
    return Response(content=data, media_type=media, headers={"Content-Disposition": content_disposition(name),
                                                              "Cache-Control": "no-store"})


def _org(ctx: VmCtx) -> str:
    return "-".join(filter(None, (ctx.tenant.slug or "vulnops", ctx.subdivision_name)))


def _snapshot(ctx: VmCtx, estates: Optional[str], host_type: Optional[str], open_view: bool = True):
    rows, latest, wf, sel = F._rows(ctx, estates, host_type, open_view)
    if not sel:
        raise HTTPException(404, "No estates selected")
    return rows, latest, sel


def _per_estate_files(ctx, sel, groups: dict, what: str, host_type, day, one_book_title: str):
    """One workbook per estate; several estates -> a zip (spec 9)."""
    org = _org(ctx)
    if len(sel) == 1:
        e = sel[0]
        data = X.vulnerability_workbook({e.code: groups.get(e.id, [])}, one_book_title)
        return _file(ctx, data, X.file_name(org, what, [e.code], host_type, "xlsx", day), X.XLSX, what, sel)
    files = {X.file_name(org, what, [e.code], host_type, "xlsx", day):
             X.vulnerability_workbook({e.code: groups.get(e.id, [])}, one_book_title) for e in sel}
    return _file(ctx, X.zip_files(files), X.file_name(org, what, [e.code for e in sel], host_type, "zip", day),
                 X.ZIP, what, sel)


# ── vulnerabilities (search, side panel, ticked rows) ──────────────────────
class VulnExportIn(BaseModel):
    estates: Optional[str] = None
    host_type: Optional[str] = None
    q: Optional[str] = None
    chips: List[dict] = []
    status: str = "open"
    finding_ids: Optional[List[str]] = None      # ticked rows only
    layout: str = "files"                        # files (zip when several estates) | sheets (one workbook)


@router.post("/vulnerabilities")
def export_vulnerabilities(body: VulnExportIn, ctx: VmCtx = Depends(vm_context)):
    rows, latest, sel = _snapshot(ctx, body.estates, body.host_type,
                                  open_view=body.status in ("open", "accepted", "scheduled"))
    if body.status != "all":
        rows = [r for r in rows if r["status"] == body.status]
    try:
        rows = analysis.apply_filters(rows, body.chips, body.q)
    except ValueError as e:
        raise HTTPException(422, str(e))
    if body.finding_ids is not None:
        wanted = set(body.finding_ids)
        rows = [r for r in rows if r["id"] in wanted]
    groups = defaultdict(list)
    for r in rows:
        groups[r["estate_id"]].append(r)
    day = max((u.week_ending for u in latest.values()), default=None)
    if body.layout == "sheets":
        data = X.vulnerability_workbook({e.code: groups.get(e.id, []) for e in sel})
        name = X.file_name(_org(ctx), "vulnerabilities", [e.code for e in sel], body.host_type, "xlsx", day)
        return _file(ctx, data, name, X.XLSX, "vulnerabilities", sel)
    return _per_estate_files(ctx, sel, groups, "vulnerabilities", body.host_type, day, "Vulnerabilities")


@router.get("/critical-high-by-age")
def export_critical_high_by_age(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                                ctx: VmCtx = Depends(vm_context)):
    """Matrix page: Critical and High open findings in the 90+, 61-90, 31-60, 15-30 day groups."""
    rows, latest, sel = _snapshot(ctx, estates, host_type)
    bands = [("90+ days", 91, None), ("61-90 days", 61, 90), ("31-60 days", 31, 60), ("15-30 days", 15, 30)]
    wb = Workbook()
    for label, lo, hi in bands:
        rs = [r for r in rows if r["status"] == analysis.OPEN and r["severity"] in ("Critical", "High")
              and r["age"] is not None and r["age"] >= lo and (hi is None or r["age"] <= hi)]
        X.add_sheet(wb, label, X.ASSET_HEADERS, X.asset_rows(rs),
                    widths={"Asset": 24, "Vulnerabilities to Remediate": 90}, wrap=[3])
    day = max((u.week_ending for u in latest.values()), default=None)
    name = X.file_name(_org(ctx), "critical-high-by-age", [e.code for e in sel], host_type, "xlsx", day)
    return _file(ctx, X.to_bytes(wb), name, X.XLSX, "Critical and High by age", sel)


# ── asset remediation lists (spec 8.2) ─────────────────────────────────────
@router.get("/asset-lists")
def export_asset_lists(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                       severity: str = Query("Critical,High"),
                       kind: str = Query("both", pattern="^(high_priority|high_impact|both|it_team)$"),
                       lists: Optional[str] = Query(None, pattern="^[a-z_,]{1,80}$"),
                       ages: Optional[str] = Query(None, max_length=200),
                       asset_types: Optional[str] = Query(None, pattern=r"^[SDO](,[SDO]){0,2}$"),
                       ctx: VmCtx = Depends(vm_context)):
    """High Priority: top 20 assets by high priority. High Impact: top 30 assets with more than 5 open
    findings. Sent to IT team: assets with findings of plugins handed to the IT team.
    Addendum 2 §8: `lists` ticks any of high_priority,high_impact,it_team (the first two share one
    file, IT team is its own file); `ages` limits High Priority / High Impact to Tenable age buckets
    (days since first seen); IT team ignores age."""
    rows, latest, sel = _snapshot(ctx, estates, host_type)
    sevs = {s.strip() for s in severity.split(",") if s.strip()} or set(scoring.CLASSES)
    types = set(asset_types.split(",")) if asset_types else HT_NAME.keys()
    open_rows = [r for r in rows if r["status"] == analysis.OPEN and r["severity"] in sevs and r["host_type"] in types]
    chosen = set((lists or "").split(",")) - {""} if lists else \
        ({"high_priority", "high_impact"} if kind == "both" else {kind})
    if not chosen or not chosen <= {"high_priority", "high_impact", "it_team"}:
        raise HTTPException(422, "Choose at least one list: high_priority, high_impact, it_team")
    valid_ages = [b[0] for b in scoring.TENABLE_BUCKETS]
    age_sel = [a.strip() for a in (ages or "").split(",") if a.strip()]
    if any(a not in valid_ages for a in age_sel):
        raise HTTPException(422, f"Ages must be among {valid_ages}")

    def age_ok(r):
        if not age_sel:
            return True
        if not r.get("first_seen"):
            return False
        return scoring.tenable_bucket((r["week"] - r["first_seen"]).days) in age_sel

    age_label = ", ".join(a if a.endswith("Days") else f"{a} Days" for a in age_sel) if age_sel else "all ages"
    vhdr = list(X.ASSET_HEADERS)
    vhdr[3] = f"{vhdr[3]} (ages: {age_label})"
    it_keys = set()
    if "it_team" in chosen:
        from app.api.vm.workflow import _visible_tracker
        # same tracker visibility as the tracker page (assigned-only unless tracker.read_all)
        for t in _visible_tracker(ctx).filter(TrackerEntry.estate_id.in_([e.id for e in sel]),
                                              TrackerEntry.it_team_at.isnot(None)):
            it_keys.add((t.estate_id, t.host_type, t.plugin_id))
    org, day = _org(ctx), max((u.week_ending for u in latest.values()), default=None)
    widths = {"Asset": 24, vhdr[3]: 90, "Vulnerabilities to Remediate": 90}
    files = {}
    for e in sel:
        mine = [r for r in open_rows if r["estate_id"] == e.id]
        aged = [r for r in mine if age_ok(r)]
        if chosen & {"high_priority", "high_impact"}:
            wb = Workbook()
            if "high_priority" in chosen:
                assets = X.asset_rows([r for r in aged if r["high_priority"]])[:20]
                X.add_sheet(wb, "High priority", vhdr, assets, widths=widths, wrap=[3])
            if "high_impact" in chosen:
                assets = sorted([a for a in X.asset_rows(aged) if a[2] > 5],
                                key=lambda a: (-a[2], -a[6], str(a[0])))[:30]
                X.add_sheet(wb, "High Impact (most findings)", vhdr, assets, widths=widths, wrap=[3])
            what = "-".join(k.replace("_", "-") for k in ("high_priority", "high_impact") if k in chosen)
            files[X.file_name(org, f"asset-remediation-{what}", [e.code], host_type, "xlsx", day)] = X.to_bytes(wb)
        if "it_team" in chosen:
            wb = Workbook()
            rs = [r for r in mine if (r["estate_id"], r["host_type"], r["plugin_id"]) in it_keys]
            X.add_sheet(wb, "Sent to IT team", X.ASSET_HEADERS, X.asset_rows(rs),
                        widths={"Asset": 24, "Vulnerabilities to Remediate": 90}, wrap=[3])
            files[X.file_name(org, "asset-remediation-it-team", [e.code], host_type, "xlsx", day)] = X.to_bytes(wb)
    if len(files) == 1:
        (name, data), = files.items()
        return _file(ctx, data, name, X.XLSX, "asset remediation list", sel)
    return _file(ctx, X.zip_files(files), X.file_name(org, "asset-remediation", [e.code for e in sel], host_type,
                                                      "zip", day), X.ZIP, "asset remediation lists", sel)


# ── tracker, risk register, exclusions ─────────────────────────────────────
TRACKER_HEADERS = ["Estate", "Type", "Plugin ID", "Vulnerability", "Severity", "Status", "Devices", "Engineer",
                   "Ticket ref", "Change ref", "Patching system", "Controls", "Sent to IT team", "IT team note",
                   "Counted as fixed", "Created", "Updated"]


@router.get("/tracker")
def export_tracker(estates: Optional[str] = Query(None), host_type: Optional[str] = None,
                   tab: Optional[str] = None, severity: Optional[str] = None, mine: bool = False,
                   it_team: bool = False, ctx: VmCtx = Depends(vm_context)):
    items = WF.list_tracker(estates, host_type, tab, severity, mine, it_team, ctx)["items"]
    sel = ctx.select(estates)
    rows = [[i["estate_code"], HT_NAME.get(i["host_type"], i["host_type"]), i["plugin_id"], i["plugin_name"],
             i["severity"], i["status"], (i.get("devices") or {}).get("text"), i["assigned_to"], i["ticket_ref"],
             i["change_ref"], i["patching"], i["alternative_control"], (i["it_team"] or {}).get("at"),
             (i["it_team"] or {}).get("note"), i["mostly_fixed"], i["created_at"], i["updated_at"]] for i in items]
    wb = Workbook()
    X.add_sheet(wb, "Remediation tracker", TRACKER_HEADERS, rows, widths={"Vulnerability": 50, "Devices": 30})
    # one row per asset for the tracked vulnerabilities still open (spec 9)
    tracked = {(i["estate_id"], i["host_type"], i["plugin_id"]) for i in items}
    snap, latest, _, _ = F._rows(ctx, estates, host_type, open_view=True)
    open_rows = [r for r in snap if r["status"] == analysis.OPEN
                 and (r["estate_id"], r["host_type"], r["plugin_id"]) in tracked]
    X.add_sheet(wb, "Devices to fix", X.ASSET_HEADERS, X.asset_rows(open_rows),
                widths={"Asset": 24, "Vulnerabilities to Remediate": 90}, wrap=[3])
    name = X.file_name(_org(ctx), "remediation-tracker", [e.code for e in sel], host_type, "xlsx", date.today())
    return _file(ctx, X.to_bytes(wb), name, X.XLSX, "remediation tracker", sel)


@router.get("/risks")
def export_risks(ctx: VmCtx = Depends(vm_context)):
    data = WF.list_risks(ctx)
    cols = risk_rules.RK_COLS + risk_rules.CALCULATED
    wb = Workbook()
    X.add_sheet(wb, "Risk register", [label for _, label in cols],
                [[(r["fields"] or {}).get(k) if k in risk_rules.KEYS else r["calculated"].get(k) for k, _ in cols]
                 for r in data["risks"]], widths={"Risk description": 50, "Effect of risk occurring": 40})
    X.add_sheet(wb, "Linked vulnerabilities", ["Risk ID", "Estate", "Type", "Plugin ID", "Devices", "Reason",
                                               "Accepted on", "Review by", "Approved by", "Reference",
                                               "Alternative control", "Counts as accepted"],
                [[r["risk_code"], l["estate_code"], HT_NAME.get(l["host_type"]), l["plugin_id"],
                  ", ".join(l["hosts"] or []) or "All devices", l["reason"], l["accepted_on"], l["review_by"],
                  l["approved_by"], l["ref"], l["alt_control"], r["is_acceptance"]]
                 for r in data["risks"] for l in r["links"]])
    name = X.file_name(_org(ctx), "risk-register", [], None, "xlsx", date.today())
    return _file(ctx, X.to_bytes(wb), name, X.XLSX, "risk register", ctx.estates)


@router.get("/exclusions")
def export_exclusions(estates: Optional[str] = Query(None), ctx: VmCtx = Depends(vm_context)):
    sel = ctx.select(estates)
    rows = WF.list_exclusions(estates, None, ctx)
    label = {"decommissioned": "Decommissioned", "manual_fix": "Marked fixed by hand", "keep_out": "Kept out"}
    wb = Workbook()
    X.add_sheet(wb, "Devices", ["Estate", "Kind", "Device", "Plugins", "Effective on", "Until upload", "Reason",
                                "Findings cleared now", "Added"],
                [[x["estate_code"], label.get(x["kind"], x["kind"]), x["device_key"], x["plugin_ids"],
                  x["effective_on"], x["until_week"], x["reason"], x["findings_cleared"], x["created_at"]]
                 for x in rows])
    name = X.file_name(_org(ctx), "decommissioned-and-exclusions", [e.code for e in sel], None, "xlsx", date.today())
    return _file(ctx, X.to_bytes(wb), name, X.XLSX, "decommissioned devices", sel)


@router.get("/lookup")
def export_lookup(q: str = Query(..., min_length=1, max_length=2000), host_type: Optional[str] = Query(None),
                  ctx: VmCtx = Depends(vm_context)):
    """Server Lookup results as Excel (one sheet per search)."""
    from app.services.vm import device_search as DS
    try:
        searches = DS.parse_searches(q)
    except DS.SearchError as e:
        raise HTTPException(422, str(e))
    devs = DS.build_index(ctx, host_type)
    wb = Workbook()
    for i, (text, terms) in enumerate(searches[:20]):
        r = DS.run(devs, text, terms)
        X.add_sheet(wb, f"{i + 1} {text}"[:31], ["Device", "Tenant", "Type", "IP", "FQDN", "OS", "Role", "Service",
                                                 "Owner", "Sources", "Matched on"],
                    [[d["name"], ", ".join(d["estates"]), d["host_type"], d["ip"], d["fqdn"], d["os"], d["role"],
                      d["service"], d["owner"], ", ".join(d["sources"]), ", ".join(d["matched_on"])]
                     for d in r["devices"]], widths={"Device": 24, "OS": 30, "Matched on": 30})
    name = X.file_name(_org(ctx), "server-lookup", [], host_type, "xlsx", date.today())
    return _file(ctx, X.to_bytes(wb), name, X.XLSX, f"server lookup: {q[:80]}", ctx.estates)


# ── CSVs ───────────────────────────────────────────────────────────────────
HISTORY_COLS = ["open", "high_priority", "accepted", "scheduled", "fixed_rows", "kev_open", "fixed",
                "new"]


@router.get("/history.csv")
def export_history(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                   ctx: VmCtx = Depends(vm_context)):
    """Every saved upload with all metrics (spec 9 History CSV)."""
    sel = ctx.select(estates)
    hist = derived.history(ctx.db, ctx, sel, host_type, None)
    ups = {u.id: u for u in analysis.current_uploads(ctx.db, [e.id for e in sel])}
    codes = {e.id: e.code for e in sel}
    rows = []
    for eid, h in hist.items():
        for p in h["points"]:
            u = ups.get(p["upload_id"])
            rows.append([codes.get(eid), p["week_ending"], u.file_name if u else None,
                         u.created_at.date() if u else None] + [p.get(k) for k in HISTORY_COLS]
                        + [(p.get("by_class") or {}).get(c) for c in scoring.CLASSES])
    rows.sort(key=lambda r: (r[1], r[0] or ""))
    data = X.to_csv(["Estate", "Week ending", "File", "Uploaded", "Open", "High priority",
                     "Accepted", "Scheduled", "Fixed rows kept", "CISA KEV open", "Fixed since previous",
                     "New"] + [f"Open {c}" for c in scoring.CLASSES], rows)
    name = X.file_name(_org(ctx), "vulnerability-history", [e.code for e in sel], host_type, "csv")
    return _file(ctx, data, name, X.CSV, "upload history CSV", sel)


@router.get("/scan-health.csv")
def export_scan_health(estates: Optional[str] = Query(None), host_type: Optional[str] = None,
                       status: Optional[str] = None, q: Optional[str] = None, ctx: VmCtx = Depends(vm_context)):
    sel = ctx.select(estates)
    devs = SH.scan_health_devices(estates, host_type, status, q, ctx)["devices"]
    data = X.to_csv(["Device", "IP", "FQDN", "Estate", "Host type", "Status", "Why", "Last authenticated scan",
                     "Last seen by credential checks", "OS", "Master Server List role", "Master Server List service",
                     "Master Server List owner", "Source"],
                    [[d["host"], d["ipv4"], d["fqdn"], d["estate_code"], d["host_type"], d["status"], d["why"],
                      d["last_auth"], d["last_cred_seen"], d["os"], d["msl_role"], d["msl_service"], d["msl_owner"],
                      d["source"]] for d in devs])
    name = X.file_name(_org(ctx), "scan-health", [e.code for e in sel], host_type, "csv", date.today())
    return _file(ctx, data, name, X.CSV, "scan health CSV", sel)


# ── remediation plan (top fixes) and progress review ──────────────────────
@router.get("/remediation-plan")
def export_remediation_plan(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                            limit: int = Query(50, le=200), plugins: Optional[str] = Query(None, max_length=20000),
                            ctx: VmCtx = Depends(vm_context)):
    """plugins: optional "D:12345,S:678" (or bare plugin IDs) limiting the plan to ticked items."""
    rows, latest, sel = _snapshot(ctx, estates, host_type)
    rows = [r for r in rows if r["status"] == analysis.OPEN]
    if plugins:
        want = {p.strip() for p in plugins.split(",") if p.strip()}
        rows = [r for r in rows if r["plugin_id"] in want or f"{r['host_type']}:{r['plugin_id']}" in want]
    wb = Workbook()
    for e in sel:
        mine = [r for r in rows if r["estate_id"] == e.id]
        groups = analysis.group(mine, "patches")
        groups.sort(key=lambda g: (-g["findings"], scoring.CLASSES.index(g["worst_severity"])))
        hosts = defaultdict(set)
        for r in mine:
            hosts[analysis.patch_groups.patch_key(r["plugin_name"], r["family"])].add(r["host"])
        X.add_sheet(wb, e.code, ["Patch / fix", "Findings cleared", "Assets", "High priority", "Worst severity",
                                 "Devices"],
                    [[g["label"], g["findings"], g["asset_count"], g["high_priority"], g["worst_severity"],
                      ", ".join(sorted(hosts.get(g["key"], set()))[:200])] for g in groups[:limit]],
                    widths={"Patch / fix": 50, "Devices": 80}, wrap=[5])
    day = max((u.week_ending for u in latest.values()), default=None)
    name = X.file_name(_org(ctx), "remediation-plan", [e.code for e in sel], host_type, "xlsx", day)
    return _file(ctx, X.to_bytes(wb), name, X.XLSX, "remediation plan", sel)


@router.get("/progress-review")
def export_progress_review(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                           period: str = "30d", start: Optional[str] = None, end: Optional[str] = None,
                           ctx: VmCtx = Depends(vm_context)):
    """Progress review for the period (spec 8.2): comparison, weekly trend, fixed
    by week, then each estate's open vulnerabilities on its own sheet."""
    sel = ctx.select(estates)
    cmp_rows = F.compare(estates, host_type, period, start, end, ctx)["rows"]
    tr = F.trend(estates, host_type, period, start, end, ctx)
    fx = F.fixed(estates, host_type, period, start, end, "week", ctx, "findings")
    wb = Workbook()
    columns = [("code", "Estate"), ("as_at", "As at"), ("open", "Open"),
               ("high_priority", "High priority"), ("critical", "Critical"),
               ("fixed_in_period", "Fixed in period"), ("avg_days_to_fix", "Avg days to fix"),
               ("accepted", "Accepted")]
    X.add_sheet(wb, "Summary", [label for _, label in columns],
                [[row.get(key) for key, _ in columns] for row in cmp_rows])
    week_keys = ["week", "open", "high_priority", "new", "fixed", "accepted"]
    X.add_sheet(wb, "Weekly trend", ["Week", "Open", "High priority", "New", "Fixed", "Accepted"]
                + [f"Fixed {c}" for c in scoring.CLASSES],
                [[w.get(k) for k in week_keys] + [w.get(f"fixed_{c}") for c in scoring.CLASSES]
                 for w in tr.get("weeks", [])])
    X.add_sheet(wb, "Fixed by week", ["Week starting", "Fixed"] + list(scoring.CLASSES),
                [[b["start"], b.get("total")] + [b.get(c) for c in scoring.CLASSES] for b in fx.get("buckets", [])])
    rows, _, _, _ = F._rows(ctx, estates, host_type, open_view=True)
    for e in sel:
        X.add_sheet(wb, f"{e.code} open", X.ASSET_HEADERS,
                    X.asset_rows([r for r in rows if r["estate_id"] == e.id and r["status"] == analysis.OPEN]),
                    widths={"Asset": 24, "Vulnerabilities to Remediate": 90}, wrap=[3])
    p = tr.get("period") or {}
    name = X.file_name(_org(ctx), "progress-review", [e.code for e in sel], host_type, "xlsx", p.get("end"))
    return _file(ctx, X.to_bytes(wb), name, X.XLSX, "progress review", sel)


# ── PowerPoint decks (spec 8.2 Client meeting decks) ──────────────────────
def _top4(rows: list) -> list:
    out = rows[:4]
    if len(rows) > 4:
        out = out + [[f"+ {len(rows) - 4} more", "", "", ""]]
    return out


def desktop_split(ctx, e, week, items: list) -> dict:
    """Addendum 2 §6: desktop fixes of the latest upload split by who fixed them. IT team = the
    plugin's tracker item was sent to the IT team (whatever the send date); everything else,
    including untracked plugins that lost devices, is the remediation team."""
    wk = scoring.week_key(week)
    fixes = [f for h in F._history(ctx, [e], "D", wk).values() for f in h["fixes"]
             if scoring.week_key(f["fixed_on"]) == wk]
    sent = {i["plugin_id"] for i in items if i.get("it_team")}
    rows, _, _ = analysis.snapshot(ctx.db, ctx, [e], skip_tenable_fixed=True)
    still_open = {r["plugin_id"] for r in rows if r["host_type"] == "D" and r["status"] == analysis.OPEN}
    by_plugin, meta = defaultdict(set), {}
    for f in fixes:
        by_plugin[f["plugin_id"]].add(f["asset_id"])
        meta[f["plugin_id"]] = (f["plugin_name"], f["severity"])
    groups = {"remediation": [], "IT team": []}
    for pid, devs in by_plugin.items():
        name, sev = meta[pid]
        groups["IT team" if pid in sent else "remediation"].append(
            [name, sev, len(devs), "Partly fixed" if pid in still_open else "Fixed"])
    for g in groups.values():
        g.sort(key=lambda r: (-r[2], scoring.CLASSES.index(r[1]) if r[1] in scoring.CLASSES else 9, r[0]))
    return groups


def _estate_slide(deck, ctx, e, ht, period, start, end, p_start, p_end):
    """Weekly meeting: one slide per estate and host type: what was done, what is being done."""
    s = deck.slide(f"{ctx.report_name(e)} ({e.code}): {HT_NAME[ht]}",
                   f"As at the latest upload. Period {p_start} to {p_end}.")
    home = F.home(e.code, ht, period, start, end, ctx)
    est = (home["estates"] or [{}])[0]
    tr = F.trend(e.code, ht, period, start, end, ctx)
    last = (tr.get("points") or [{}])[-1] if tr.get("points") else {}
    deck.kpis(s, [("Open", est.get("open"), None), ("High priority", est.get("high_priority"), "danger"),
                  ("Fixed in period", est.get("fixed_in_period"), "good"),
                  ("New since previous upload", last.get("new"), None)])
    items = WF.list_tracker(e.code, ht, None, None, False, False, ctx)["items"]
    if ctx.subdivision_assets is not None:
        current, _, _ = analysis.snapshot(ctx.db, ctx, [e])
        open_counts = Counter(r["plugin_id"] for r in current if r["status"] == analysis.OPEN and r["host_type"] == ht)
        items = [i | {"last_open": open_counts[i["plugin_id"]]} for i in items if i["plugin_id"] in open_counts]
    if ht == "D":
        label = ctx.settings.get("remediation_label") or "Remediation team"
        g = desktop_split(ctx, e, last["week_ending"], items) if last.get("week_ending") else {"remediation": [], "IT team": []}
        sph, it = g["remediation"], g["IT team"]
        deck._text(s, 0.45, 2.45, 12.4, 0.35,
                   f"{label} {len(sph)} fixed · {sum(r[2] for r in sph)} devices · "
                   f"IT team {len(it)} fixed · {sum(r[2] for r in it)} devices", size=12, bold=True)
        hdr = ["Vulnerability", "Severity", "Cleared", "Status"]
        deck._text(s, 0.45, 2.8, 6.1, 0.3, f"Vulnerability · fixed by {label}", size=12, bold=True)
        deck.table(s, hdr, _top4(sph), x=0.45, y=3.1, w=6.1, row_h=0.3, font=9)
        deck._text(s, 0.45, 5.1, 6.1, 0.3, "Vulnerability · fixed by IT team", size=12, bold=True)
        deck.table(s, hdr, _top4(it), x=0.45, y=5.4, w=6.1, row_h=0.3, font=9)
        doing = sorted([i for i in items if i["tab"] != "Remediated"],
                       key=lambda i: (scoring.CLASSES.index(i["severity"]) if i["severity"] in scoring.CLASSES else 9,
                                      -(i.get("last_open") or 0)))
        rows = [[i["plugin_name"], i["severity"] or "", i.get("last_open") if i.get("last_open") is not None else "",
                 "With IT team" if i["it_team"] else f"With {label}"] for i in doing]
        deck._text(s, 6.8, 2.8, 6.1, 0.3, "What is being done", size=12, bold=True)
        deck.table(s, ["Vulnerability", "Severity", "Asset count", "Status"], rows[:8] + ([[f"+ {len(rows) - 8} more", "", "", ""]] if len(rows) > 8 else []),
                   x=6.8, y=3.1, w=6.1, row_h=0.3, font=9)
        return
    wk = F.week_detail(last["week_ending"], e.code, ht, ctx) if last.get("week_ending") else {"top": []}
    done = [f"{t['plugin_name']} ({t['plugin_id']}): {t['devices']} device(s) cleared" for t in wk["top"]]
    deck.bullets(s, 0.45, 2.85, 6.1, 4.3, "What was done (latest upload)", done)
    doing = [f"{i['plugin_name']} - {i['status']}" + (f", {i['assigned_to']}" if i["assigned_to"] else "")
             + (f", ticket {i['ticket_ref']}" if i["ticket_ref"] else "") + (" (with IT team)" if i["it_team"] else "")
             for i in sorted([i for i in items if i["tab"] != "Remediated"],
                             key=lambda i: scoring.CLASSES.index(i["severity"]) if i["severity"] in scoring.CLASSES else 9)[:8]]
    deck.bullets(s, 6.8, 2.85, 6.1, 4.3, "What is being done (remediation tracker)", doing)


def _service_review(deck, ctx, sel, label, host_type, period, start, end):
    codes = ",".join(e.code for e in sel)
    tr = F.trend(codes, host_type, period, start, end, ctx)
    weeks = tr.get("weeks") or []
    p = tr.get("period") or {}
    s = deck.slide(f"Service review: {label}", f"Period {p.get('start')} to {p.get('end')}")
    fx = F.fixed(codes, host_type, period, start, end, "week", ctx, "findings")
    cmp_rows = [r for r in F.compare(codes, host_type, period, start, end, ctx)["rows"] if r.get("as_at")]
    open_now = sum(r.get("open") or 0 for r in cmp_rows)
    past = sum(r.get("high_priority") or 0 for r in cmp_rows)
    deck.kpis(s, [("Open now", open_now, None), ("High priority now", past, "danger"),
                  ("Fixed in period", fx["total"], "good")])
    if len(weeks) >= 2:
        deck.bars(s, [w["week"] for w in weeks], {"Open": [w.get("open") for w in weeks],
                                                  "High priority": [w.get("high_priority") for w in weeks]},
                  0.45, 2.8, 6.2, 4.4, "Open and high priority by week", line=True)
        deck.bars(s, [w["week"] for w in weeks], {"Fixed": [w.get("fixed") for w in weeks],
                                                  "New": [w.get("new") for w in weeks]},
                  6.85, 2.8, 6.0, 4.4, "Fixed vs new by week")
    else:
        deck.bullets(s, 0.45, 2.8, 12.4, 1.5, "Trend",
                     ["Only one upload in this period: the weekly trend starts once a second upload is saved."])
    s2 = deck.slide(f"Remediation progress: {label}")
    deck.table(s2, ["Estate", "As at", "Open", "High priority", "High priority %", "Critical", "Fixed in period",
                    "Avg days to fix", "Accepted"],
               [[r["code"], r.get("as_at"), r.get("open"), r.get("high_priority"), r.get("high_priority_pct"), r.get("critical"),
                 r.get("fixed_in_period"), r.get("avg_days_to_fix"), r.get("accepted")]
                for r in cmp_rows], y=1.4)
    tops = F.top_fixes(codes, host_type, 5, ctx)["estates"]
    lines = [f"{t['code']}: {p['label']} clears {p['findings']} finding(s) on {p['asset_count']} asset(s)"
             for t in tops for p in t["patches"][:3]]
    deck.bullets(s2, 0.45, 1.6 + 0.32 * (len(cmp_rows) + 1) + 0.3, 12.4, 3.5, "Top remediation opportunities", lines)


def _report_rows(ctx, sel, host_type, after, before):
    uploads = analysis.latest_uploads(ctx.db, ctx.tenant_id, [e.id for e in sel], after, before)
    rows, _, _ = analysis.snapshot(ctx.db, ctx, sel, skip_tenable_fixed=True, uploads=uploads)
    return analysis.filter_host_type([r for r in rows if r["status"] == analysis.OPEN], host_type)


def _matrix_table(rows):
    matrix = analysis.matrix(rows)
    counts = {(c["severity"], c["bucket"]): c["value"] for c in matrix["cells"]}
    return ["Severity", *matrix["buckets"], "Total"], [
        [severity, *(counts[(severity, b)] for b in matrix["buckets"]), matrix["totals"][severity]]
        for severity in matrix["classes"]
    ]


@router.get("/matrix.xlsx")
def export_matrix(estates: Optional[str] = Query(None), host_type: Optional[str] = None,
                  period: str = "30d", start: Optional[str] = None, end: Optional[str] = None,
                  ctx: VmCtx = Depends(vm_context)):
    sel, anchor, after, before = _report_period(ctx, estates, period, start, end)
    header, rows = _matrix_table(_report_rows(ctx, sel, host_type, after, before))
    wb = Workbook()
    X.add_sheet(wb, "Severity and age", header, rows)
    X.add_sheet(wb, "Scope", ["Field", "Value"], [["Period start", after], ["Period end", before],
                ["Estates", ", ".join(e.code for e in sel)], ["Assets", HT_NAME.get(host_type, "All")],
                ["Rules", "Raw" if ctx.rules_raw else "Applied"]])
    return _file(ctx, X.to_bytes(wb), X.file_name(_org(ctx), "matrix", [e.code for e in sel], host_type, "xlsx", anchor),
                 X.XLSX, "vulnerability matrix", sel)


def _report_period(ctx, estates, period, start, end):
    sel = ctx.select(estates)
    if not sel:
        raise HTTPException(404, "No estates selected")
    anchor = analysis.anchor_week(ctx.db, sel)
    if anchor is None:
        raise HTTPException(422, "No weekly uploads yet for the selected estates")
    try:
        after, before = analysis.period_range(period, anchor, start, end,
                                              earliest=analysis.earliest_week(ctx.db, sel) if period == "all" else None)
    except ValueError as error:
        raise HTTPException(422, "Invalid period dates") from error
    return sel, anchor, after, before


def _week_table(weeks):
    keys = ["week", "open", "high_priority", "new", "new_with_asset", "fixed", "left_with_asset", "rerated"]
    headers = ["Week", "Open", "High priority", "New", "On new assets", "Fixed", "Left with assets", "Re-rated"]
    return headers, [[week.get(key, 0) for key in keys] for week in weeks]


@router.get("/week-in-review.xlsx")
def week_in_review(estates: Optional[str] = Query(None), host_type: Optional[str] = None,
                   period: str = "30d", start: Optional[str] = None, end: Optional[str] = None,
                   ctx: VmCtx = Depends(vm_context)):
    sel, anchor, _, _ = _report_period(ctx, estates, period, start, end)
    codes = ",".join(e.code for e in sel)
    trend = F.trend(codes, host_type, period, start, end, ctx)
    weeks = trend["weeks"][-1:]
    wb = Workbook()
    headers, rows = _week_table(weeks)
    X.add_sheet(wb, "Week in review", headers, rows)
    if weeks:
        details = F.week_detail(weeks[0]["week"], codes, host_type, ctx)
        X.add_sheet(wb, "Fixed by estate", ["Estate", "Fixes"], list(details["per_estate"].items()))
        X.add_sheet(wb, "Top fixes", ["Plugin ID", "Vulnerability", "Devices"],
                    [[t["plugin_id"], t["plugin_name"], t["devices"]] for t in details["top"]])
    return _file(ctx, X.to_bytes(wb), X.file_name(_org(ctx), "week-in-review", [e.code for e in sel], host_type, "xlsx", anchor),
                 X.XLSX, "week in review", sel)


def _compact_deck(deck, kind, ctx, sel, codes, host_type, period, start, end, p_start, p_end, severity, min_age):
    rows = _report_rows(ctx, sel, host_type, p_start, p_end)
    if kind == "matrix":
        slide = deck.slide("Open vulnerabilities by severity and age", f"{p_start} to {p_end}")
        headers, cells = _matrix_table(rows)
        deck.table(slide, headers, cells, y=1.45)
        deck.bullets(slide, 0.45, 4.3, 12.4, 2.4, "How to read the matrix", [
            "Each cell counts open findings. Age starts from first observed or resurfaced.",
        ])
    elif kind == "week_change":
        trend = F.trend(codes, host_type, period, start, end, ctx)
        slide = deck.slide("Week-on-week change")
        headers, weeks = _week_table(trend["weeks"][-2:])
        deck.table(slide, headers, weeks, y=1.45)
        deck.kpis(slide, [("Exploitable now", analysis.summary(rows)["exploitable"], "danger")], y=3.25)
    elif kind == "quick":
        selected = set(severity.split(",")) if severity else set(scoring.CLASSES)
        rows = [r for r in rows if r["severity"] in selected and (r["age"] or 0) >= min_age]
        totals = analysis.summary(rows)
        slide = deck.slide("Quick view", f"{p_start} to {p_end} · {HT_NAME.get(host_type, 'All assets')}")
        deck.kpis(slide, [("Open", totals["open"], None), ("Critical", totals["by_class"]["Critical"], "danger"),
                          ("High priority", totals["high_priority"], "danger"), ("Exploitable", totals["exploitable"], "warning")])
        counts = defaultdict(list)
        for row in rows:
            counts[row["estate_id"]].append(row)
        summary = [(e.code, analysis.summary(counts[e.id])) for e in sel]
        deck.table(slide, ["Estate", "Open", "High priority", "Exploitable"],
                   [[code, figures["open"], figures["high_priority"], figures["exploitable"]]
                    for code, figures in summary[:12]], y=2.8)
        if len(summary) > 12:
            deck._text(slide, .45, 7, 12, .25, "Totals include all selected estates.", size=10)
    else:
        _service_review(deck, ctx, sel, "all selected estates", host_type, period, start, end)

@router.get("/deck")
def export_deck(kind: str = Query("weekly", pattern="^(weekly|service|both|quick|week_change|executive|matrix)$"), estates: Optional[str] = Query(None),
                host_type: Optional[str] = Query(None), period: str = "30d", start: Optional[str] = None,
                end: Optional[str] = None, combined: bool = True, ctx: VmCtx = Depends(vm_context),
                severity: Optional[str] = Query(None, max_length=100), min_age: int = Query(0, ge=0, le=36500)):
    sel, anchor, p_start, p_end = _report_period(ctx, estates, period, start, end)
    deck = X.Deck()
    title = {"weekly": "Weekly vulnerability meeting", "service": "Service review",
             "both": "Weekly meeting and service review", "quick": "Quick view", "week_change": "Week-on-week change",
             "executive": "Combined executive review", "matrix": "Vulnerability matrix explained"}[kind]
    deck.title_slide("Demo Data · " + title if (ctx.tenant.features or {}).get("demo_data") is True else title, [ctx.settings.get("report_label") or ctx.tenant.name, ", ".join(ctx.report_name(e) for e in sel), f"As at {anchor}"])
    codes = ",".join(e.code for e in sel)
    if kind in ("quick", "week_change", "executive", "matrix"):
        _compact_deck(deck, kind, ctx, sel, codes, host_type, period, start, end, p_start, p_end, severity, min_age)
    if kind in ("weekly", "both"):
        s = deck.slide("Overview", f"All selected estates, as at {anchor}")
        home = F.home(codes, host_type, period, start, end, ctx)
        deck.kpis(s, [("Open", home["overall"]["open"], None), ("High priority", home["overall"]["high_priority"], "danger"),
                      ("CISA KEV open", home["overall"]["kev_open"], "danger"),
                      ("Fixed in period", sum(e.get("fixed_in_period") or 0 for e in home["estates"]), "good")])
        ests = [x for x in home["estates"] if x.get("as_at")]
        deck.bars(s, [x["code"] for x in ests], {"Open": [x["open"] for x in ests],
                                                 "High priority": [x["high_priority"] for x in ests]},
                  0.45, 2.8, 6.2, 4.4, "Open and high priority by estate")
        deck.table(s, ["Estate", "As at", "Open", "High priority", "Critical", "Fixed"],
                   [[x["code"], x["as_at"], x["open"], x["high_priority"], x["by_class"]["Critical"], x["fixed_in_period"]]
                    for x in ests], x=6.85, y=2.8, w=6.0)
        for e in sel:
            for ht in ("D", "S", "O") if host_type == "O" else ("D", "S"):
                if host_type in HT_NAME and ht != host_type:
                    continue
                _estate_slide(deck, ctx, e, ht, period, start, end, p_start, p_end)
    if kind in ("service", "both"):
        if combined or len(sel) == 1:
            _service_review(deck, ctx, sel, "all selected estates" if len(sel) > 1 else sel[0].name, host_type,
                            period, start, end)
        else:
            for e in sel:
                _service_review(deck, ctx, [e], e.name, host_type, period, start, end)
    name = X.file_name(_org(ctx), f"{kind}-deck", [e.code for e in sel], host_type, "pptx", anchor)
    return _file(ctx, deck.save(), name, X.PPTX, title, sel)
