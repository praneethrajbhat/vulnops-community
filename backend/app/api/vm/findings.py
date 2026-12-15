"""Home, age matrix, search, drill-down, progress (spec 6, 8.2)."""
import re
from collections import Counter, defaultdict
from datetime import date
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel

from app.models.vm import VmAsset, VmFinding, VmPlugin, VmUpload
from app.services.vm import analysis, asset_metadata, derived, patch_groups, scoring
from app.services.vm.scope import VmCtx, vm_context

router = APIRouter(tags=["Vulnerability Manager"])

ROW_FIELDS = ("id", "estate_id", "estate_code", "asset_id", "short_key", "host", "ipv4", "fqdn", "os", "host_type", "plugin_id",
              "plugin_name", "family", "severity", "cvss", "vpr", "epss", "kev", "exploit", "cves", "port",
              "state", "status", "reason", "first_seen", "last_seen", "last_fixed", "age", "exploitable",
              "high_priority", "priority", "bucket", "fixer", "risk_modified", "unsupported", "patch_published",
              "last_auth_scan")


def _rows(ctx: VmCtx, estates: Optional[str], host_type: Optional[str], open_view: bool = False):
    """open_view: the caller only uses open / accepted / scheduled findings."""
    sel = ctx.select(estates)
    rows, latest, wf = analysis.snapshot(ctx.db, ctx, sel, skip_tenable_fixed=open_view)
    codes = {e.id: e.code for e in sel}
    for r in rows:
        r["estate_code"] = codes.get(r["estate_id"])
    return analysis.filter_host_type(rows, host_type), latest, wf, sel


def _slim(r: dict) -> dict:
    return {k: r.get(k) for k in ROW_FIELDS} | {"age_started_on": r.get("sla_start")}


_SUMMARY_KEYS = tuple(analysis.summary([]).keys())


def _point_summary(p: Optional[dict]) -> dict:
    if not p:
        return analysis.summary([])
    return {k: p.get(k) for k in _SUMMARY_KEYS}


def _add(total: dict, s: dict):
    for k, v in s.items():
        if k == "by_class":
            for c, n in v.items():
                total["by_class"][c] = total["by_class"].get(c, 0) + n
        else:
            total[k] = total.get(k, 0) + (v or 0)


def _history(ctx: VmCtx, sel: list, host_type: Optional[str], since):
    """Stored per-upload figures and fixes (see services/vm/derived.py)."""
    return derived.history(ctx.db, ctx, sel, host_type, since)


def _latest_summary(ctx: VmCtx, sel: list, host_type: Optional[str]) -> dict:
    rows, latest, _ = analysis.snapshot(ctx.db, ctx, sel)
    by_estate = defaultdict(list)
    for row in analysis.filter_host_type(rows, host_type):
        by_estate[row["estate_id"]].append(row)
    overall = analysis.summary([])
    estates = []
    for estate in sel:
        upload = latest.get(estate.id)
        figures = analysis.summary(by_estate[estate.id])
        _add(overall, figures)
        estates.append({"estate_id": estate.id, "code": estate.code, "name": ctx.report_name(estate), "color": estate.color,
                        "as_at": upload.week_ending if upload else None, "upload_id": upload.id if upload else None,
                        **figures, "fixed_in_period": None})
    return {"as_at": max((u.week_ending for u in latest.values()), default=None),
            "overall": overall, "estates": estates, "updating": False, "period": {"start": None, "end": None}}


@router.get("/summary")
def home(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
         period: str = Query("30d"), start: Optional[str] = None, end: Optional[str] = None,
         ctx: VmCtx = Depends(vm_context), lite: bool = False):
    sel = ctx.select(estates)
    if lite:
        return _latest_summary(ctx, sel, host_type)
    latest = analysis.latest_uploads(ctx.db, ctx.tenant_id, [e.id for e in sel])
    anchor = max((u.week_ending for u in latest.values()), default=None)
    overall = analysis.summary([])
    out = {"as_at": anchor, "overall": overall, "estates": [], "updating": False}
    p_start, p_end = analysis.period_range(period, anchor, start, end, earliest=analysis.earliest_week(ctx.db, ctx.select(estates)) if period == "all" else None) if anchor else (None, None)
    hist = _history(ctx, sel, host_type, p_start) if anchor else {}
    for e in sel:
        u = latest.get(e.id)
        h = hist.get(e.id) or {"points": [], "fixes": [], "updating": False}
        s = _point_summary(h["points"][-1] if h["points"] else None)
        _add(overall, s)
        fixed_n = sum(1 for f in h["fixes"] if p_start and p_start <= f["fixed_on"] <= p_end)
        out["updating"] = out["updating"] or h["updating"]
        out["estates"].append({"estate_id": e.id, "code": e.code, "name": ctx.report_name(e), "color": e.color,
                               "as_at": u.week_ending if u else None, "upload_id": u.id if u else None,
                               **s, "fixed_in_period": fixed_n})
    out["period"] = {"start": p_start, "end": p_end}
    return out


@router.get("/matrix")
def age_matrix(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
               count: str = Query("findings", pattern="^(findings|assets|plugins)$"), raw: bool = False,
               ctx: VmCtx = Depends(vm_context)):
    rows, latest, _, _ = _rows(ctx, estates, host_type, open_view=True)
    if raw or ctx.rules_raw:
        rows = analysis.raw_open(rows)
    m = analysis.matrix(rows, count)
    m["as_at"] = max((u.week_ending for u in latest.values()), default=None)
    m["raw"] = raw or ctx.rules_raw
    # Tenable dashboard buckets (by days since first seen), Critical-Low
    tb = Counter()
    for r in rows:
        if r["status"] == analysis.OPEN and r["severity"] != "Info" and r["first_seen"]:
            tb[(r["severity"], scoring.tenable_bucket((r["week"] - r["first_seen"]).days))] += 1
    m["tenable_buckets"] = [b[0] for b in scoring.TENABLE_BUCKETS]
    m["tenable_cells"] = [{"severity": s, "bucket": b, "value": tb[(s, b)]}
                          for s in scoring.CLASSES[:4] for b, _, _ in scoring.TENABLE_BUCKETS]
    return m


class SearchIn(BaseModel):
    estates: Optional[str] = None
    host_type: Optional[str] = None
    q: Optional[str] = None
    chips: List[dict] = []
    group_by: str = "findings"
    status: str = "open"            # open | all | accepted | fixed | scheduled
    page: int = 1
    page_size: int = 100
    sort: Optional[str] = None
    raw: bool = False                # Addendum 2 §5: same set as the Raw matrix


@router.post("/search")
def search(body: SearchIn, ctx: VmCtx = Depends(vm_context)):
    if body.group_by not in ("findings", "assets", "plugins", "patches"):
        raise HTTPException(422, "group_by must be findings, assets, plugins or patches")
    rows, latest, wf, _ = _rows(ctx, body.estates, body.host_type,
                                open_view=body.status in ("open", "accepted", "scheduled"))
    if body.raw:                     # explicit Raw open set (ownership Latest check)
        rows = analysis.raw_open(rows)
    if body.status != "all":
        rows = [r for r in rows if r["status"] == body.status]
    try:
        rows = analysis.apply_filters(rows, body.chips, body.q)
    except ValueError as e:
        raise HTTPException(422, str(e))
    page_size = max(1, min(body.page_size, 500))
    desc = bool(body.sort and body.sort.startswith("-"))
    skey = (body.sort or "").lstrip("-")

    def _sorted(items, get):
        # Column sort (reference §5 data-srsort): blanks last in either direction.
        have = [x for x in items if get(x) not in (None, "")]
        return sorted(have, key=get, reverse=desc) + [x for x in items if get(x) in (None, "")]
    if body.group_by == "findings":
        rows.sort(key=lambda r: (scoring.CLASSES.index(r["severity"]), -(r["age"] or 0)))
        if skey == "severity":
            rows.sort(key=lambda r: scoring.CLASSES.index(r["severity"]), reverse=desc)
        elif skey in analysis.SEARCH_FIELDS:
            g = analysis.SEARCH_FIELDS[skey]
            rows = _sorted(rows, lambda r: (lambda v: v.lower() if isinstance(v, str) else v)(g(r)))
        total = len(rows)
        items = [_slim(r) | {"chip": analysis.chip_state(wf, r["estate_id"], r["host_type"], r["plugin_id"],
                                                         r["host"])}
                 for r in rows[(body.page - 1) * page_size: body.page * page_size]]
    else:
        groups = analysis.group(rows, body.group_by)
        if skey in ("label", "findings", "asset_count", "high_priority", "plugin_count"):
            groups = _sorted(groups, lambda x: x.get(skey).lower() if isinstance(x.get(skey), str) else x.get(skey))
        elif skey == "worst_severity":
            groups.sort(key=lambda x: scoring.CLASSES.index(x["worst_severity"]), reverse=desc)
        total = len(groups)
        items = groups[(body.page - 1) * page_size: body.page * page_size]
        if body.group_by == "plugins":
            for g in items:
                g["chip"] = analysis.chip_state(wf, g["estate_id"], g["host_type"], g["plugin_id"])
    out = {"total": total, "page": body.page, "page_size": page_size, "group_by": body.group_by, "items": items,
           "fields": sorted(analysis.SEARCH_FIELDS), "operators": sorted(analysis.OPERATORS)}
    if total == 0 and _is_cve_search(body) and not _latest_have_cves(ctx, latest):
        out["notice"] = CVE_MISSING_NOTICE
        out["cve_data"] = False
    return out


CVE_MISSING_NOTICE = ("Nothing matches. The latest uploads for these tenants have no CVE column, so a CVE search "
                      "cannot match anything yet. Add the CVE column to the Tenable exports and upload again.")
_CVE_RX = re.compile(r"\bcve-\d{4}-\d{3,}", re.I)


def _is_cve_search(body: "SearchIn") -> bool:
    return bool(_CVE_RX.search(body.q or "")) or any(c.get("field") == "cve" for c in body.chips or [])


def _latest_have_cves(ctx: VmCtx, latest: dict) -> bool:
    """True if any finding in the estates' latest uploads has CVE data."""
    from sqlalchemy import text as _t
    ids = [u.id for u in latest.values()]
    if not ids:
        return False
    return bool(ctx.db.execute(_t(
        "SELECT EXISTS (SELECT 1 FROM vm_findings f JOIN vm_plugins p ON p.tenant_id = f.tenant_id "
        "AND p.plugin_id = f.plugin_id WHERE f.upload_id = ANY(:ids) AND coalesce(p.cves, '') <> '')"),
        {"ids": ids}).scalar())


QUICK_FILTERS = {
    "high_priority": ("High priority", lambda r, it: r["high_priority"]),
    "crit_high": ("Critical + High", lambda r, it: r["severity"] in ("Critical", "High")),
    "exploitable": ("Exploitable", lambda r, it: bool(r.get("exploitable"))),
    "older_90": ("Older than 90 days", lambda r, it: (r["age"] or 0) > 90),
    "it_team": ("With IT team", lambda r, it: r["it_team"]),
}


@router.get("/search/quick-counts")
def quick_counts(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                 ctx: VmCtx = Depends(vm_context)):
    """Open-finding counts for the quick filters on the search page."""
    rows, _, wf, _ = _rows(ctx, estates, host_type, open_view=True)
    rows = [r for r in rows if r["status"] == analysis.OPEN]
    it = None
    return {"open": len(rows), "filters": [{"key": k, "label": label, "count": sum(1 for r in rows if f(r, it))}
                                           for k, (label, f) in QUICK_FILTERS.items()]}


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: str, response: Response, ctx: VmCtx = Depends(vm_context)):
    estate_ids = [estate.id for estate in ctx.estates]
    finding = (ctx.db.query(VmFinding)
               .join(VmUpload, VmUpload.id == VmFinding.upload_id)
               .filter(VmFinding.id == finding_id, VmFinding.tenant_id == ctx.tenant_id,
                       VmFinding.estate_id.in_(estate_ids), VmUpload.tenant_id == ctx.tenant_id,
                       VmUpload.estate_id == VmFinding.estate_id, VmUpload.is_current.is_(True))
               .first())
    if finding is None or (ctx.subdivision_assets is not None and finding.asset_id not in ctx.subdivision_assets):
        raise HTTPException(404, "Finding not found")
    plugin = (ctx.db.query(VmPlugin)
              .filter_by(tenant_id=ctx.tenant_id, plugin_id=finding.plugin_id).first())
    response.headers["Cache-Control"] = "private, no-store"
    detail = finding.scanner_detail or {}
    return {"plugin_id": finding.plugin_id, "name": plugin.name if plugin else None,
            "description": detail.get("description"), "solution": detail.get("solution"),
            "output": detail.get("output"), "kev": bool(plugin and plugin.kev),
            "exploitable": bool(plugin and scoring.is_exploitable(plugin.kev, plugin.epss,
                                                               analysis.exploitable_epss(ctx.settings)))}


@router.get("/assets/{asset_id}")
def asset_detail(asset_id: str, ctx: VmCtx = Depends(vm_context)):
    a = ctx.db.query(VmAsset).filter(VmAsset.id == asset_id, VmAsset.tenant_id == ctx.tenant_id).first()
    if (a is None or a.estate_id not in {e.id for e in ctx.estates}
            or (ctx.subdivision_assets is not None and a.id not in ctx.subdivision_assets)):
        raise HTTPException(404, "Asset not found")
    estate = ctx.by_id(a.estate_id)
    rows, _, wf = analysis.snapshot(ctx.db, ctx, [estate])
    mine = [r for r in rows if r["asset_id"] == a.id]
    correction = wf.asset_overrides.get(a.id)
    for r in mine:
        r["estate_code"] = estate.code
    return {"asset": {"id": a.id, "estate_code": estate.code, "name": correction.display_name if correction and correction.display_name else a.name, "aliases": a.aliases,
                      "host_type": asset_metadata.host_type(a.os, a.host_type, correction, raw=ctx.rules_raw), "os": a.os, "ipv4": a.ipv4, "fqdn": a.fqdn,
                      "last_auth_scan": a.last_auth_scan, "asset_owner": a.asset_owner},
            "summary": analysis.summary(mine),
            "findings": [_slim(r) | {"chip": analysis.chip_state(wf, r["estate_id"], r["host_type"], r["plugin_id"],
                                                                 r["host"])}
                         for r in sorted(mine, key=lambda r: scoring.CLASSES.index(r["severity"]))]}


@router.get("/trend")
def trend(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None), period: str = "90d",
          start: Optional[str] = None, end: Optional[str] = None, ctx: VmCtx = Depends(vm_context),
          minimum_weeks: bool = False):
    sel = ctx.select(estates)
    anchor = analysis.anchor_week(ctx.db, sel)
    if anchor is None:
        return {"points": [], "weeks": []}
    p_start, p_end = analysis.period_range(period, anchor, start, end, earliest=analysis.earliest_week(ctx.db, ctx.select(estates)) if period == "all" else None)
    if minimum_weeks:
        floor = analysis.recent_week_floor(ctx.db, ctx.tenant_id, [e.id for e in sel], p_end, 8)
        if floor:
            p_start = min(p_start, floor)
    hist = _history(ctx, sel, host_type, p_start)
    codes = {e.id: e.code for e in sel}
    points = []
    for eid, h in hist.items():
        for p in h["points"]:
            if p_start <= p["week_ending"] <= p_end:
                points.append(p | {"estate_code": codes[eid]})
    # combined per week (spec: weekly trend fixed vs new)
    weeks = defaultdict(Counter)
    latest_points = {}
    for p in sorted(points, key=lambda point: point["week_ending"]):
        wk = scoring.week_key(p["week_ending"])
        latest_points[(wk, p["estate_id"])] = p
        for k in ("fixed", "new", "new_with_asset", "open_change", "left_with_asset", "rerated"):
            weeks[wk][k] += p.get(k) or 0
        for s, n in (p.get("fixed_by_class") or {}).items():
            weeks[wk][f"fixed_{s}"] += n
    for (wk, _), point in latest_points.items():
        for key in ("open", "high_priority", "accepted"):
            weeks[wk][key] += point.get(key) or 0
    weekly = [{"week": wk, **dict(c)} for wk, c in sorted(weeks.items())]
    return {"period": {"start": p_start, "end": p_end}, "points": points, "weeks": weekly,
            "updating": any(h["updating"] for h in hist.values())}


def _fixed_details(fixes, estates):
    codes = {estate.id: estate.code for estate in estates}
    ordered = sorted(fixes, key=lambda f: (f["fixed_on"], f["estate_id"], f["finding_key"]))
    return [{"estate_code": codes[f["estate_id"]], "plugin_id": f["plugin_id"],
             "plugin_name": f["plugin_name"], "host": f["host"], "severity": f["severity"],
             "fixed_on": f["fixed_on"], "kind": f["kind"]} for f in ordered[:100]]


@router.get("/trend/week")
def week_detail(week: date, estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                ctx: VmCtx = Depends(vm_context), details: bool = False):
    """Biggest wins for one week: fixes per estate and the 5 vulnerabilities
    that cleared the most devices."""
    sel = ctx.select(estates)
    wk = scoring.week_key(week)
    hist = _history(ctx, sel, host_type, wk)
    fixes = [f for h in hist.values() for f in h["fixes"] if scoring.week_key(f["fixed_on"]) == wk]
    codes = {e.id: e.code for e in sel}
    per_estate = Counter(codes[f["estate_id"]] for f in fixes)
    by_plugin = defaultdict(set)
    names = {}
    for f in fixes:
        by_plugin[f["plugin_id"]].add((f["estate_id"], f["asset_id"]))
        names[f["plugin_id"]] = f["plugin_name"]
    top = sorted(by_plugin.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:5]
    result = {"week": wk, "fixes": len(fixes), "per_estate": dict(per_estate),
              "top": [{"plugin_id": pid, "plugin_name": names[pid], "devices": len(d)} for pid, d in top]}
    if details:
        result["findings"] = _fixed_details(fixes, sel)
    return result


@router.get("/fixed")
def fixed(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None), period: str = "90d",
          start: Optional[str] = None, end: Optional[str] = None, by: str = Query("week", pattern="^(week|month)$"),
          ctx: VmCtx = Depends(vm_context), count: str = Query("findings", pattern="^(findings|assets|plugins)$"),
          bucket: Optional[date] = None,
          column: str = Query("total", pattern="^(total|Critical|High|Medium|Low|Info)$")):
    sel = ctx.select(estates)
    anchor = analysis.anchor_week(ctx.db, sel)
    if anchor is None:
        return {"fixes": 0, "findings": []} if bucket else {"buckets": [], "total": 0}
    p_start, p_end = analysis.period_range(period, anchor, start, end, earliest=analysis.earliest_week(ctx.db, ctx.select(estates)) if period == "all" else None)
    hist = _history(ctx, sel, host_type, p_start)
    fixes = [f for h in hist.values() for f in h["fixes"] if p_start <= f["fixed_on"] <= p_end]
    def group_key(finding):
        day = finding["fixed_on"]
        return scoring.week_key(day) if by == "week" else day.replace(day=1)

    def columns(finding):
        return ("total", finding["severity"])

    if bucket:
        selected = [finding for finding in fixes if group_key(finding) == bucket and column in columns(finding)]
        return {"fixes": len(selected), "findings": _fixed_details(selected, sel)}
    # Count by (reference §13 vulnops-remcount): every fix, distinct assets, or distinct plugins.
    ident = (lambda f: id(f)) if count == "findings" else \
        (lambda f: (f["estate_id"], f["asset_id"])) if count == "assets" else (lambda f: (f["estate_id"], f["plugin_id"]))
    seen = defaultdict(set)
    for f in fixes:
        for col in columns(f):
            seen[(group_key(f), col)].add(ident(f))
    buckets = defaultdict(Counter)
    for (k, col), ids in seen.items():
        buckets[k][col] = len(ids)
    uniq = lambda pred: len({ident(f) for f in fixes if pred(f)})
    return {"period": {"start": p_start, "end": p_end}, "total": uniq(lambda f: True), "count": count,
            "buckets": [{"start": k, **dict(c)} for k, c in sorted(buckets.items())],
            "updating": any(h["updating"] for h in hist.values())}


@router.get("/compare")
def compare(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None), period: str = "30d",
            start: Optional[str] = None, end: Optional[str] = None, ctx: VmCtx = Depends(vm_context)):
    sel = ctx.select(estates)
    anchor = analysis.anchor_week(ctx.db, sel)
    hist = {}
    if anchor is not None:
        p_start, p_end = analysis.period_range(period, anchor, start, end, earliest=analysis.earliest_week(ctx.db, ctx.select(estates)) if period == "all" else None)
        hist = _history(ctx, sel, host_type, p_start)
    out = []
    for e in sel:
        h = hist.get(e.id)
        if not h or not h["points"]:
            out.append({"code": e.code, "name": ctx.report_name(e), "as_at": None})
            continue
        last = h["points"][-1]
        s = _point_summary(last)
        fx = [f for f in h["fixes"] if p_start <= f["fixed_on"] <= p_end]
        ttf = [f["time_to_fix"] for f in fx if f["time_to_fix"] is not None]
        out.append({"code": e.code, "name": ctx.report_name(e), "as_at": last["week_ending"], "open": s["open"],
                    "high_priority": s["high_priority"], "high_priority_pct": round(100 * s["high_priority"] / s["open"], 1) if s["open"] else 0,
                    "critical": s["by_class"]["Critical"], "fixed_in_period": len(fx),
                    "avg_days_to_fix": round(sum(ttf) / len(ttf), 1) if ttf else None, "accepted": s["accepted"]})
    return {"rows": out}


@router.get("/top-fixes")
def top_fixes(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
              limit: int = Query(20, le=100), ctx: VmCtx = Depends(vm_context)):
    """Patches that clear the most open findings, per estate (spec 8.2)."""
    rows, _, _, sel = _rows(ctx, estates, host_type, open_view=True)
    rows = [r for r in rows if r["status"] == analysis.OPEN]
    out = []
    for e in sel:
        groups = analysis.group([r for r in rows if r["estate_id"] == e.id], "patches")
        groups.sort(key=lambda g: (-g["findings"], scoring.CLASSES.index(g["worst_severity"])))
        out.append({"code": e.code, "patches": groups[:limit]})
    return {"estates": out}
