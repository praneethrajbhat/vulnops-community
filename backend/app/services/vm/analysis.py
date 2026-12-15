"""
Vulnerability Manager calculations over stored snapshots (spec section 6).

Everything here reads real stored rows: vm_findings joined to vm_assets and
vm_plugins for the CURRENT upload(s), plus workflow state (risk links,
estate rules, exclusions, tracker). Part 3 adds the Others asset type to
finding views and reports that follow the global Assets filter.
"""
import fnmatch
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Iterable, Optional

from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.models.vm import (DeviceExclusion, EstateRule, Risk, RiskLink,
                           VmUpload)
from app.models.vuln_tracker import TrackerEntry
from app.services.vm import asset_metadata, patch_groups, risk_rules, scoring, tracker_math

HT_LABEL = {"S": "Server", "D": "Desktop", "O": "Other"}
OPEN, FIXED, ACCEPTED, SCHEDULED, EXCLUDED = "open", "fixed", "accepted", "scheduled", "excluded"
GRACE_DAYS = 7


# ── snapshot loading ──────────────────────────────────────────────────────
_ROW_SQL = text("""
    SELECT f.id, f.estate_id, f.upload_id, f.finding_key, f.plugin_id, f.state, f.first_seen, f.resurfaced,
           f.last_fixed, f.last_seen, f.age_days, f.port, f.risk_modified, f.sla_start,
           a.id AS asset_id, a.name AS host, a.short_key, a.aliases, a.host_type, a.os, a.ipv4, a.fqdn,
           a.last_auth_scan,
           p.name AS plugin_name, p.family, COALESCE(f.severity, p.severity) AS severity, p.cvss, p.vpr, p.epss, p.kev, p.exploit,
           p.patch_published, p.unsupported, p.cves
    FROM vm_findings f
    JOIN vm_assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.estate_id = f.estate_id
    LEFT JOIN vm_plugins p ON p.tenant_id = f.tenant_id AND p.plugin_id = f.plugin_id
    WHERE f.upload_id = ANY(:ids) AND a.host_type IN ('S', 'D', 'O')
""")


_ROW_SQL_RAW = str(_ROW_SQL).replace(":ids", "%(ids)s")
# Rows Tenable reports FIXED always resolve to FIXED (or EXCLUDED when kept
# out), never open / accepted / scheduled, so views of those statuses skip them.
_ROW_SQL_RAW_NOT_FIXED = _ROW_SQL_RAW + " AND f.state <> 'F'"


def current_uploads(db: Session, estate_ids: list, kind: str = "weekly") -> list:
    if not estate_ids:
        return []
    return (db.query(VmUpload).filter(VmUpload.estate_id.in_(estate_ids), VmUpload.kind == kind,
                                      VmUpload.is_current.is_(True))
            .order_by(VmUpload.week_ending).all())


def latest_uploads(db: Session, tenant_id: str, estate_ids: list,
                   start: Optional[date] = None, end: Optional[date] = None) -> dict:
    """Return only the newest current snapshot per authorized estate."""
    if not estate_ids:
        return {}
    query = db.query(VmUpload).filter(VmUpload.tenant_id == tenant_id, VmUpload.estate_id.in_(estate_ids),
                                      VmUpload.kind == "weekly", VmUpload.is_current.is_(True))
    if start:
        query = query.filter(VmUpload.week_ending >= start)
    if end:
        query = query.filter(VmUpload.week_ending <= end)
    rows = query.distinct(VmUpload.estate_id).order_by(VmUpload.estate_id, VmUpload.week_ending.desc(), VmUpload.id)
    return {row.estate_id: row for row in rows}


def latest_by_estate(uploads: list) -> dict:
    out = {}
    for u in uploads:
        if u.estate_id not in out or u.week_ending > out[u.estate_id].week_ending:
            out[u.estate_id] = u
    return out


def load_rows(db: Session, upload_ids: list, skip_tenable_fixed: bool = False, asset_ids: Optional[set] = None) -> list:
    """Rows of the given uploads as plain dicts. Uses the driver cursor directly
    (same SQL, same values): building SQLAlchemy Row objects for hundreds of
    thousands of rows only to turn them into dicts doubled the load time."""
    if not upload_ids:
        return []
    cur = db.connection().connection.cursor()
    try:
        sql = _ROW_SQL_RAW_NOT_FIXED if skip_tenable_fixed else _ROW_SQL_RAW
        params = {"ids": list(upload_ids)}
        if asset_ids is not None:
            sql += " AND f.asset_id = ANY(%(asset_ids)s)"
            params["asset_ids"] = list(asset_ids)
        cur.execute(sql, params)
        cols = [c[0] for c in cur.description]
        rows = [dict(zip(cols, t)) for t in cur.fetchall()]
    finally:
        cur.close()
    for r in rows:
        r["severity"] = r["severity"] or "Info"
    return rows


# ── workflow context + open-status resolver (spec 6.3) ────────────────────
@dataclass
class Workflow:
    epss_min: float = scoring.EPSS_HIGH                      # Exploitable: KEV or EPSS >= this
    risk_links: dict = field(default_factory=dict)        # (estate, ht, pid) -> set(hosts) | None(all)
    risk_links_all: dict = field(default_factory=dict)    # incl. non-accepted, for chips
    rules: dict = field(default_factory=lambda: defaultdict(list))   # estate -> [EstateRule]
    decom: dict = field(default_factory=dict)             # (estate, key) -> date
    manual: dict = field(default_factory=lambda: defaultdict(list))  # (estate, key) -> [(pids, from, until)]
    keep_out: set = field(default_factory=set)            # (estate, key)
    tracker: dict = field(default_factory=dict)           # (estate, ht, pid) -> TrackerEntry
    remediation_label: str = "Remediation team"
    client_it_estates: set = field(default_factory=set)   # estate ids whose desktops client IT fixes
    asset_overrides: dict = field(default_factory=dict)
    latest_week: dict = field(default_factory=dict)       # estate -> week of its current snapshot
    raw: bool = False                                     # Rules: Raw (as Tenable) - no page rules


def exploitable_epss(settings: dict) -> float:
    """The organisation's Exploitable EPSS threshold (VM setting `exploitable_epss`, 0-1)."""
    v = settings.get("exploitable_epss")
    try:
        v = float(v)
    except (TypeError, ValueError):
        return scoring.EPSS_HIGH
    return v if 0 < v <= 1 else scoring.EPSS_HIGH


def load_workflow(db: Session, tenant_id: str, estates: list, settings: dict, raw: bool = False) -> Workflow:
    """raw=True (global Rules: Raw (as Tenable)) loads no page rules: no risk-register
    acceptances, estate rules, decommissioned / manual-fix / kept-out devices. The
    stored records are untouched; tracker items are still loaded for display only."""
    ids = [e.id for e in estates]
    wf = Workflow(epss_min=exploitable_epss(settings), raw=raw)
    codes = set(settings.get("client_it_desktop_estates", []))
    wf.remediation_label = settings.get("remediation_label") or "Remediation team"
    wf.client_it_estates = {e.id for e in estates if e.code in codes}
    if not ids:
        return wf
    wf.asset_overrides = asset_metadata.overrides(db, tenant_id, ids)
    from sqlalchemy import func as _f
    wf.latest_week = dict(db.query(VmUpload.estate_id, _f.max(VmUpload.week_ending)).filter(
        VmUpload.estate_id.in_(ids), VmUpload.kind == "weekly", VmUpload.is_current.is_(True))
        .group_by(VmUpload.estate_id).all())
    risks = {r.id: r for r in db.query(Risk).filter(Risk.tenant_id == tenant_id)}
    for l in db.query(RiskLink).filter(RiskLink.estate_id.in_(ids)):
        key = (l.estate_id, l.host_type, l.plugin_id)
        hosts = {h.lower() for h in (l.hosts or [])} or None
        wf.risk_links_all[key] = l
        r = risks.get(l.risk_id)
        if not raw and r is not None and risk_rules.is_acceptance((r.fields or {}).get("response")):
            wf.risk_links[key] = hosts
    for rule in db.query(EstateRule).filter(EstateRule.estate_id.in_(ids)) if not raw else ():
        wf.rules[rule.estate_id].append(rule)
    for x in db.query(DeviceExclusion).filter(DeviceExclusion.estate_id.in_(ids)) if not raw else ():
        k = (x.estate_id, x.device_key.lower())
        if x.kind == "decommissioned":
            wf.decom[k] = x.effective_on
        elif x.kind == "manual_fix":
            wf.manual[k].append((set(x.plugin_ids or []), x.effective_on, x.until_week))
        elif x.kind == "keep_out":
            wf.keep_out.add(k)
    for t in db.query(TrackerEntry).filter(TrackerEntry.estate_id.in_(ids), TrackerEntry.host_type.isnot(None)):
        wf.tracker[(t.estate_id, t.host_type, t.plugin_id)] = t
    return wf


def _glob(pattern: Optional[str], value: str) -> bool:
    if not pattern:
        return True
    p = pattern.lower()
    if not any(ch in p for ch in "*?["):
        return p in (value or "").lower()
    return fnmatch.fnmatch((value or "").lower(), p)


def resolve(row: dict, wf: Workflow, week: date) -> tuple[str, Optional[str]]:
    """Status of one finding in a snapshot at `week`, with the reason."""
    est, key, ht, pid = row["estate_id"], (row["short_key"] or "").lower(), row["host_type"], row["plugin_id"]
    if wf.raw:                       # Raw (as Tenable): Active/New/Resurfaced open, Fixed fixed
        return (FIXED, "Fixed in Tenable") if row["state"] == "F" else (OPEN, None)
    if (est, key) in wf.keep_out:
        return EXCLUDED, "Kept out of this estate"
    if row["state"] == "F":
        return FIXED, "Fixed in Tenable"
    if row["risk_modified"] == "A":
        return ACCEPTED, "Tenable risk modified: Accepted"
    link = wf.risk_links.get((est, ht, pid), False)
    if link is not False and (link is None or key in link):
        return ACCEPTED, "Accepted in the risk register"
    for rule in wf.rules.get(est, []):
        if (rule.plugin_pattern or rule.host_pattern) and _glob(rule.plugin_pattern, row["plugin_name"] or "") \
                and _glob(rule.host_pattern, row["host"] or ""):
            if rule.rule_type == "accepted_risk":
                return ACCEPTED, "Estate accepted-risk rule"
    current = wf.latest_week.get(est) == week          # the estate's current snapshot
    d = wf.decom.get((est, key))
    # Decommissioned: fixed from its date in later uploads, and immediately in
    # the current view even when the date is after that snapshot.
    if d is not None and (d <= week or current):
        row["fixed_from"] = d
        return FIXED, "Decommissioned"
    # Marked fixed by hand: the snapshot that was current when it was marked,
    # until the next upload shows Tenable's own view (spec 6.3 #5). Older
    # history is never rewritten.
    for pids, start, until in wf.manual.get((est, key), []):
        if pid in pids and (week == until if until is not None else start <= week):
            row["fixed_from"] = start
            return FIXED, "Marked fixed by hand"
    t = wf.tracker.get((est, ht, pid))
    if t is not None and t.status == tracker_math.REMEDIATED and not t.mostly_fixed and t.resolved_at:
        days = (week - t.resolved_at.date()).days
        if 0 <= days <= GRACE_DAYS:
            row["fixed_from"] = t.resolved_at.date()
            return FIXED, "Remediated in the tracker (7-day grace)"
    for rule in wf.rules.get(est, []):
        if rule.rule_type == "scheduled_exclusion" and (rule.plugin_pattern or rule.host_pattern) \
                and _glob(rule.plugin_pattern, row["plugin_name"] or "") and _glob(rule.host_pattern, row["host"] or ""):
            return SCHEDULED, "Scheduled exclusion"
    return OPEN, None


def enrich(row: dict, wf: Workflow, week: date) -> dict:
    asset_metadata.project_finding(row, wf.asset_overrides.get(row.get("asset_id")), raw=wf.raw)
    status, reason = resolve(row, wf, week)
    a = scoring.age(week, row["sla_start"])
    t = wf.tracker.get((row["estate_id"], row["host_type"], row["plugin_id"]))
    row["it_team"] = bool(t is not None and t.it_team_at)
    row["exploitable"] = scoring.is_exploitable(row["kev"], row["epss"], wf.epss_min)
    priority = scoring.priority(row["severity"], row["cvss"], row["epss"])
    row.update(status=status, reason=reason, age=a, high_priority=priority in ("P1", "P2"),
               priority=priority,
               bucket=scoring.matrix_bucket(a), week=week,
               fixer=who_fixes(row, wf))
    return row


def who_fixes(row: dict, wf: Workflow) -> str:
    """Choose the configured remediation responsibility label."""
    if row["host_type"] == "D" and row["estate_id"] in wf.client_it_estates:
        return "Client IT"
    return wf.remediation_label


def rules_raw(ctx, raw: Optional[bool] = None) -> bool:
    """The Rules mode for a read: explicit, else the request's global filter
    (VmCtx.rules_raw). Contexts without it (Celery, derived refresh) are Applied."""
    return bool(getattr(ctx, "rules_raw", False)) if raw is None else bool(raw)


def snapshot(db: Session, ctx, estates: list, skip_tenable_fixed: bool = False,
             raw: Optional[bool] = None, *, uploads: Optional[dict] = None) -> tuple[list, dict, Workflow]:
    """Enriched rows of the latest current upload of each estate. With
    skip_tenable_fixed, rows Tenable reports FIXED are left out (for views that
    only show open / accepted / scheduled findings)."""
    latest = uploads if uploads is not None else latest_uploads(db, ctx.tenant_id, [e.id for e in estates])
    wf = load_workflow(db, ctx.tenant_id, estates, ctx.settings, raw=rules_raw(ctx, raw))
    rows = load_rows(db, [u.id for u in latest.values()], skip_tenable_fixed, getattr(ctx, "subdivision_assets", None))
    weeks = {u.id: u.week_ending for u in latest.values()}
    return [enrich(r, wf, weeks[r["upload_id"]]) for r in rows], latest, wf


# ── filters ───────────────────────────────────────────────────────────────
def filter_host_type(rows: list, host_type: Optional[str]) -> list:
    if host_type in ("S", "D", "O"):
        return [r for r in rows if r["host_type"] == host_type]
    return rows


SEARCH_FIELDS = {
    "estate": lambda r: r.get("estate_code"), "asset": lambda r: f"{r['host']}|{r['aliases'] or ''}",
    "ipv4": lambda r: r["ipv4"], "fqdn": lambda r: r["fqdn"], "os": lambda r: r["os"],
    "asset_type": lambda r: HT_LABEL.get(r["host_type"]), "severity": lambda r: r["severity"],
    "state": lambda r: {"A": "Active", "N": "New", "R": "Resurfaced", "F": "Fixed"}.get(r["state"]),
    "risk_modified": lambda r: {"A": "Accepted", "R": "Recast"}.get(r["risk_modified"] or "", ""),
    "plugin_id": lambda r: r["plugin_id"], "plugin_name": lambda r: r["plugin_name"],
    "plugin_family": lambda r: r["family"], "cve": lambda r: r["cves"], "port": lambda r: r["port"],
    "cvss": lambda r: r["cvss"], "vpr": lambda r: r["vpr"],
    "epss_pct": lambda r: None if r["epss"] is None else r["epss"] * 100, "age": lambda r: r["age"],
    "exploit": lambda r: bool(r["exploit"]), "kev": lambda r: bool(r["kev"]),
    "unsupported": lambda r: bool(r["unsupported"]), "high_priority": lambda r: bool(r["high_priority"]),
    "exploitable": lambda r: bool(r.get("exploitable")),
    "it_team": lambda r: bool(r.get("it_team")),
    "priority": lambda r: r["priority"], "first_seen": lambda r: r["first_seen"],
    "last_seen": lambda r: r["last_seen"], "last_fixed": lambda r: r["last_fixed"],
    "patch_published": lambda r: r["patch_published"], "last_auth_scan": lambda r: r["last_auth_scan"],
    "status": lambda r: r["status"], "fixer": lambda r: r["fixer"], "bucket": lambda r: r["bucket"],
    "patch": lambda r: patch_groups.patch_key(r["plugin_name"], r["family"]),
}
OPERATORS = {"eq", "ne", "contains", "not_contains", "gt", "gte", "lt", "lte", "in"}


def _coerce(v, sample):
    if isinstance(sample, bool):
        return str(v).lower() in ("true", "1", "yes", "y")
    if isinstance(sample, (int, float)):
        return float(v)
    if isinstance(sample, date):
        return date.fromisoformat(str(v))
    return str(v)


def _match(row: dict, chip: dict) -> bool:
    getter = SEARCH_FIELDS[chip["field"]]
    val, op, want = getter(row), chip["op"], chip.get("value")
    if op in ("contains", "not_contains"):
        hit = str(want or "").lower() in str(val or "").lower()
        return hit if op == "contains" else not hit
    if op == "in":
        opts = {str(x).lower() for x in (want if isinstance(want, list) else str(want).split(","))}
        return str(val).lower() in opts
    if val is None:
        return op == "ne"
    try:
        w = _coerce(want, val)
    except (TypeError, ValueError):
        return False
    a = val.lower() if isinstance(val, str) else val
    b = w.lower() if isinstance(w, str) else w
    return {"eq": a == b, "ne": a != b, "gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]


def apply_filters(rows: list, chips: list, q: Optional[str] = None) -> list:
    """Chips joined with AND / OR where AND binds first (spec 8.2): the list is
    split on 'or' joins into groups; a row matches if any group fully matches."""
    for c in chips:
        if c.get("field") not in SEARCH_FIELDS or c.get("op") not in OPERATORS:
            raise ValueError(f"Unsupported filter {c.get('field')} {c.get('op')}")
    groups, cur = [], []
    for i, c in enumerate(chips):
        if i and str(c.get("join", "and")).lower() == "or":
            groups.append(cur)
            cur = []
        cur.append(c)
    if cur:
        groups.append(cur)
    out = rows
    if groups:
        out = [r for r in rows if any(all(_match(r, c) for c in g) for g in groups)]
    if q:
        terms = [t.strip().lower() for t in q.split(",") if t.strip()]

        def hit(r):
            hay = " ".join(str(x or "") for x in (r["host"], r["aliases"], r["ipv4"], r["fqdn"], r["plugin_id"],
                                                  r["plugin_name"], r["cves"])).lower()
            return any(t in hay for t in terms)
        out = [r for r in out if hit(r)]
    return out


def group(rows: list, by: str) -> list:
    """Group by findings | assets | plugins | patches."""
    if by == "findings":
        return rows
    keyf = {"assets": lambda r: (r["estate_id"], r["asset_id"]),
            "plugins": lambda r: (r["estate_id"], r["plugin_id"]),
            "patches": lambda r: patch_groups.patch_key(r["plugin_name"], r["family"])}[by]
    out = {}
    for r in rows:
        k = keyf(r)
        g = out.get(k)
        if g is None:
            g = out[k] = {"key": k if isinstance(k, str) else "|".join(k), "estate_id": r["estate_id"],
                          "estate_code": r.get("estate_code"), "findings": 0, "assets": set(), "plugins": set(),
                          "high_priority": 0, "worst_severity": r["severity"], "label": None, "host_type": r["host_type"]}
            g["label"] = {"assets": r["host"], "plugins": r["plugin_name"], "patches": k}[by]
            if by == "patches":
                g["versions"] = {}
            if by == "assets":
                g.update(ipv4=r["ipv4"], os=r["os"], asset_id=r["asset_id"])
            if by == "plugins":
                g.update(plugin_id=r["plugin_id"], cvss=r["cvss"], kev=r["kev"], exploit=r["exploit"])
        if by == "patches" and len(g["versions"]) < 100:
            g["versions"].setdefault(r["plugin_id"], r["plugin_name"])
        g["findings"] += 1
        g["assets"].add(r["asset_id"])
        g["plugins"].add(r["plugin_id"])
        g["high_priority"] += int(bool(r["high_priority"]))
        if scoring.CLASSES.index(r["severity"]) < scoring.CLASSES.index(g["worst_severity"]):
            g["worst_severity"] = r["severity"]
    res = []
    for g in out.values():
        g["asset_count"], g["plugin_count"] = len(g.pop("assets")), len(g.pop("plugins"))
        if by == "patches":
            g["versions"] = sorted(g["versions"].items(), key=lambda pair: (pair[1] or "", pair[0]))
        res.append(g)
    return sorted(res, key=lambda g: (scoring.CLASSES.index(g["worst_severity"]), -g["findings"]))


def raw_open(rows: list) -> list:
    """Addendum 2 §5 Raw (as Tenable): every Active/New/Resurfaced row counts as open,
    ignoring every page rule (risk register, decommissioned, manual fix, tracker grace,
    kept-out devices); Fixed rows never count. Copies, so the caller's rows are unchanged."""
    return [dict(r, status=OPEN, reason=None) for r in rows if r["state"] != "F"]


# ── matrix (spec 6.2, 8.2) ────────────────────────────────────────────────
def matrix(rows: list, count: str = "findings") -> dict:
    cells = defaultdict(set)
    totals = defaultdict(set)
    for r in rows:
        if r["status"] != OPEN or r["bucket"] is None:
            continue
        ident = {"findings": r["id"], "assets": r["asset_id"], "plugins": r["plugin_id"]}[count]
        cells[(r["severity"], r["bucket"])].add(ident)
        totals[r["severity"]].add(ident)
    return {
        "buckets": [b[0] for b in scoring.MATRIX_BUCKETS], "classes": list(scoring.CLASSES), "count": count,
        "cells": [{"severity": s, "bucket": b, "value": len(cells[(s, b)])}
                  for s in scoring.CLASSES for b, _, _ in scoring.MATRIX_BUCKETS],
        "totals": {s: len(totals[s]) for s in scoring.CLASSES},
    }


def summary(rows: list) -> dict:
    c = Counter()
    for r in rows:
        c[r["status"]] += 1
        if r["status"] == OPEN:
            c["high_priority"] += int(r["high_priority"])
            c[f"open_{r['severity']}"] += 1
            c["kev_open"] += int(bool(r["kev"]))
            c["exploitable"] += int(bool(r.get("exploitable")))
    return {"open": c[OPEN], "high_priority": c["high_priority"], "accepted": c[ACCEPTED],
            "scheduled": c[SCHEDULED], "fixed_rows": c[FIXED], "kev_open": c["kev_open"], "exploitable": c["exploitable"],
            "by_class": {s: c[f"open_{s}"] for s in scoring.CLASSES}}


# ── fixes + trend (spec 6.4, 6.5) ─────────────────────────────────────────
def anchor_week(db: Session, estates: list) -> Optional[date]:
    """Latest week_ending among the estates' current weekly uploads."""
    if not estates:
        return None
    from sqlalchemy import func as _f
    return (db.query(_f.max(VmUpload.week_ending))
            .filter(VmUpload.estate_id.in_([e.id for e in estates]), VmUpload.kind == "weekly",
                    VmUpload.is_current.is_(True)).scalar())


def window(uploads: list, since: Optional[date]) -> list:
    """Uploads from `since` onwards plus, per estate, the last one before it
    (the baseline needed for 'fixed since previous' and inferred fixes).
    Results for any period starting at or after `since` are identical to using
    the full history: a fix is never reported by an upload dated before it."""
    if since is None:
        return uploads
    keep, baseline = [], {}
    for u in uploads:                      # uploads are ordered by week_ending
        if u.week_ending >= since:
            keep.append(u)
        else:
            baseline[u.estate_id] = u
    return sorted(list(baseline.values()) + keep, key=lambda u: u.week_ending)


def estate_history(db: Session, ctx, estates: list, host_type: Optional[str] = None,
                   since: Optional[date] = None, exclude_upload_ids: Optional[set] = None,
                   raw: Optional[bool] = None) -> dict:
    """Per estate: ordered list of (upload, enriched rows). With `since`, only
    the uploads needed for periods starting on/after that date are loaded, so
    the cost is bounded by the period rather than by the whole history."""
    all_uploads = [u for u in current_uploads(db, [e.id for e in estates])
                   if not exclude_upload_ids or u.id not in exclude_upload_ids]
    uploads = window(all_uploads, since)
    wf = load_workflow(db, ctx.tenant_id, estates, ctx.settings, raw=rules_raw(ctx, raw))
    prior = _prior_explicit_fixes(db, [u for u in all_uploads if u not in uploads], wf)
    asset_ids = getattr(ctx, "subdivision_assets", None)
    rows = load_rows(db, [u.id for u in uploads], asset_ids=asset_ids)
    by_upload = defaultdict(list)
    for r in rows:
        by_upload[r["upload_id"]].append(r)
    out = defaultdict(_History)
    for u in uploads:
        rs = filter_host_type([enrich(r, wf, u.week_ending) for r in by_upload[u.id]], host_type)
        out[u.estate_id].append((u, rs))
    for eid, keys in prior.items():
        out[eid].prior_explicit = keys
    for eid, pins in load_pins(db, list(out), host_type).items():
        out[eid].pins = pins if asset_ids is None else [p for p in pins if p["asset_id"] in asset_ids]
    return out


def load_pins(db: Session, estate_ids: list, host_type: Optional[str] = None) -> dict:
    """Fix events preserved by retention deletes (vm_fix_pins), per estate."""
    from app.models.vm import VmFixPin
    out = defaultdict(list)
    if not estate_ids:
        return out
    for p in db.query(VmFixPin).filter(VmFixPin.estate_id.in_(estate_ids)):
        if host_type in ("S", "D", "O") and p.host_type != host_type:
            continue
        out[p.estate_id].append({"finding_key": p.finding_key, "estate_id": p.estate_id, "plugin_id": p.plugin_id,
                                 "plugin_name": p.plugin_name, "asset_id": p.asset_id, "host": p.host,
                                 "severity": p.severity, "host_type": p.host_type, "fixed_on": p.fixed_on,
                                 "kind": p.kind, "time_to_fix": p.time_to_fix})
    return out


class _History(list):
    """[(upload, rows)] plus finding keys explicitly fixed in uploads before
    the window (an explicit fix suppresses later inferred fixes, spec 6.4) and
    fix events preserved by retention (pins)."""
    prior_explicit: set = frozenset()
    pins: list = ()


def _prior_explicit_fixes(db: Session, earlier: list, wf: "Workflow") -> dict:
    """Finding keys with a Tenable FIXED row (last_fixed set) on a server or
    desktop in uploads outside the window, per estate (minus kept-out devices)."""
    if not earlier:
        return {}
    rows = db.execute(text("""
        SELECT DISTINCT f.estate_id, f.finding_key, a.short_key
        FROM vm_findings f JOIN vm_assets a ON a.id = f.asset_id
        WHERE f.upload_id = ANY(:ids) AND f.state = 'F' AND f.last_fixed IS NOT NULL
          AND a.host_type IN ('S', 'D', 'O')
    """), {"ids": [u.id for u in earlier]}).all()
    out = defaultdict(set)
    for estate_id, key, short in rows:
        if (estate_id, (short or "").lower()) not in wf.keep_out:
            out[estate_id].add(key)
    return out


def compute_fixes(history: list) -> list:
    """history: [(upload, rows)] oldest first, rows enriched.
    Explicit fix: a FIXED row with last_fixed (latest date wins).
    Inferred: open in upload i-1 and absent from upload i although its asset
    was still scanned -> fixed on upload i's date. Workflow fixes (decommissioned / marked
    fixed by hand) count from their effective date. Accepted are excluded."""
    fixes = {}
    prev_open = {}
    prior_explicit = getattr(history, "prior_explicit", frozenset())
    for idx, (u, rows) in enumerate(history):
        cur_open, seen = {}, set()
        for r in rows:
            k = (r["finding_key"])
            seen.add(k)
            if r["status"] == OPEN:
                cur_open[k] = r
            elif r["status"] == FIXED:
                # Explicit: Tenable FIXED row with last_fixed. Workflow
                # (decommissioned / marked fixed / tracker grace): from its
                # effective date, only for findings that were open before.
                if r["state"] == "F":
                    when, kind = r["last_fixed"], "explicit"
                elif k in prev_open:
                    when, kind = r.get("fixed_from") or r["week"], "workflow"
                else:
                    when = None
                if when is None:
                    continue
                if k not in fixes or when > fixes[k]["fixed_on"]:
                    fixes[k] = _fix(r, when, kind)
        if idx > 0:
            seen_assets = {r["asset_id"] for r in rows}
            for k, r in prev_open.items():
                if (r["asset_id"] in seen_assets and k not in seen
                        and k not in fixes and k not in prior_explicit):
                    fixes[k] = _fix(r, u.week_ending, "inferred")
        # reopened findings drop an earlier fix only if open again now
        for k in cur_open:
            if k in fixes and fixes[k]["fixed_on"] < u.week_ending and fixes[k]["kind"] in ("inferred", "workflow"):
                del fixes[k]
        prev_open = cur_open
    _apply_pins(fixes, history)
    return list(fixes.values())


def _apply_pins(fixes: dict, history: list):
    """Retention pins restore fix events that deleted uploads carried (exact
    date, kind, source). A pin does not apply when the finding is open
    in any remaining upload dated after the pinned fix (it came back), and a fix
    computed from a remaining upload dated after the pin is newer and wins."""
    pins = getattr(history, "pins", ())
    if not pins:
        return
    open_after = defaultdict(list)
    for u, rows in history:
        for r in rows:
            if r["status"] == OPEN:
                open_after[r["finding_key"]].append(u.week_ending)
    for p in pins:
        k = p["finding_key"]
        if any(w > p["fixed_on"] for w in open_after.get(k, ())):
            continue
        cur = fixes.get(k)
        if cur is not None and cur["fixed_on"] > p["fixed_on"] and cur["kind"] == "explicit":
            continue
        fixes[k] = dict(p)


def _fix(r: dict, when: date, kind: str) -> dict:
    ttf = (when - r["sla_start"]).days if r["sla_start"] else None
    return {"finding_key": r["finding_key"], "estate_id": r["estate_id"], "plugin_id": r["plugin_id"],
            "plugin_name": r["plugin_name"], "asset_id": r["asset_id"], "host": r["host"],
            "severity": r["severity"], "host_type": r["host_type"], "fixed_on": when, "kind": kind,
            "time_to_fix": ttf}


def trend(history: list) -> list:
    """Per upload: open, high priority, by class, accepted, scheduled; from the
    second upload: fixed since previous and new."""
    fixes = compute_fixes(history)
    out, prev_week, prev_open, prev_assets = [], None, {}, set()
    for u, rows in history:
        s = summary(rows)
        current = {r["finding_key"]: r for r in rows if r["status"] == OPEN}
        assets_now = {r["asset_id"] for r in rows}
        point = {"upload_id": u.id, "estate_id": u.estate_id, "week_ending": u.week_ending, **s}
        if prev_week is not None:
            fx = [f for f in fixes if prev_week < f["fixed_on"] <= u.week_ending]
            entered = current.keys() - prev_open.keys()
            exited = prev_open.keys() - current.keys()
            retained = current.keys() & prev_open.keys()
            point.update(fixed=len(fx),
                         fixed_by_class=dict(Counter(f["severity"] for f in fx)),
                         new=len(entered), new_with_asset=sum(current[key]["asset_id"] not in prev_assets for key in entered),
                         open_change=len(current) - len(prev_open),
                         left_with_asset=sum(prev_open[key]["asset_id"] not in assets_now for key in exited),
                         rerated=sum(current[key]["severity"] != prev_open[key]["severity"] for key in retained))
        out.append(point)
        prev_week, prev_open, prev_assets = u.week_ending, current, assets_now
    return out


# ── periods (spec 8.1 filter bar) ─────────────────────────────────────────
def earliest_week(db: Session, estates: list) -> Optional[date]:
    """Earliest current weekly upload among the estates (Addendum 2 §9 "All time")."""
    if not estates:
        return None
    return (db.query(func.min(VmUpload.week_ending))
            .filter(VmUpload.estate_id.in_([e.id for e in estates]), VmUpload.kind == "weekly",
                    VmUpload.is_current.is_(True)).scalar())


def recent_week_floor(db: Session, tenant_id: str, estate_ids: list, through: date, weeks: int) -> Optional[date]:
    bucket = func.date_trunc("week", VmUpload.week_ending)
    observed = (db.query(bucket)
                .filter(VmUpload.tenant_id == tenant_id, VmUpload.estate_id.in_(estate_ids),
                        VmUpload.kind == "weekly", VmUpload.is_current.is_(True),
                        VmUpload.week_ending <= through)
                .distinct().order_by(bucket.desc()).limit(weeks).all())
    return observed[-1][0].date() if observed else None


def period_range(period: str, anchor: date, start: Optional[str] = None, end: Optional[str] = None,
                 earliest: Optional[date] = None):
    if period == "all":
        # earliest first upload minus 60 days (it carries fixes back that far) to the latest upload
        return ((earliest or anchor) - timedelta(days=60)), anchor
    if period == "7d":
        return anchor - timedelta(days=6), anchor
    if period == "30d":
        return anchor - timedelta(days=29), anchor
    if period == "90d":
        return anchor - timedelta(days=89), anchor
    if period == "this_month":
        return anchor.replace(day=1), anchor
    if period == "last_month":
        first = anchor.replace(day=1)
        last = first - timedelta(days=1)
        return last.replace(day=1), last
    if period == "custom" and start and end:
        return date.fromisoformat(start), date.fromisoformat(end)
    return anchor - timedelta(days=29), anchor


# ── tracker device maths after an upload (spec 6.8) ───────────────────────
def recompute_tracker(db: Session, ctx, estate) -> int:
    """Update device counts / status for the estate's VM tracker items using
    the estate's latest upload. Returns the number of items changed."""
    latest = latest_by_estate(current_uploads(db, [estate.id])).get(estate.id)
    if latest is None:
        return 0
    # Shared tracker state is only ever reconciled under Applied rules, whatever
    # Rules mode the requesting user has selected (Phase 4 mutation guard).
    wf = load_workflow(db, ctx.tenant_id, [estate], ctx.settings, raw=False)
    open_by = defaultdict(set)
    for r in load_rows(db, [latest.id]):
        asset_metadata.project_finding(r, wf.asset_overrides.get(r["asset_id"]))
        if r["state"] != "F" and r["risk_modified"] != "A":
            open_by[(r["host_type"], r["plugin_id"])].add((r["short_key"] or "").lower())
    changed = 0
    for t in db.query(TrackerEntry).filter(TrackerEntry.estate_id == estate.id, TrackerEntry.host_type.isnot(None)):
        open_now = open_by.get((t.host_type, t.plugin_id), set())
        if t.checked_upload_id == latest.id:
            continue
        if not t.device_keys:
            t.device_keys = sorted(open_now)
            t.dev_start = len(open_now)
            t.start_upload_id = latest.id
        ds = tracker_math.device_state(set(t.device_keys), open_now)
        resolved_on = t.resolved_at.date() if t.resolved_at else None
        status, mostly = tracker_math.next_status(t.status, ds, latest.week_ending, resolved_on,
                                                  bool(t.mostly_fixed))
        if status != t.status or mostly != bool(t.mostly_fixed):
            ctx.log("tracker", t.id, f"Upload {latest.week_ending}: {t.status} -> {status}"
                    + (" (mostly fixed)" if mostly else ""), upload_id=latest.id)
            if status == tracker_math.REMEDIATED and t.status != tracker_math.REMEDIATED:
                from datetime import datetime, timezone
                t.resolved_at = datetime.combine(latest.week_ending, datetime.min.time(), tzinfo=timezone.utc)
            if status != tracker_math.REMEDIATED:
                t.resolved_at = None
            t.status, t.mostly_fixed = status, mostly
            changed += 1
        t.last_open = ds.open_now
        t.checked_upload_id = latest.id
    return changed


def device_summary(t: TrackerEntry, open_now: set) -> dict:
    ds = tracker_math.device_state(set(t.device_keys or []), open_now)
    pending = ds.still_open_from_start if t.mostly_fixed else 0
    return {"start": ds.start, "open_now": ds.open_now, "fixed": ds.fixed, "new_since_start": ds.new_since_start,
            "pending": pending, "open_devices": sorted(open_now)[:500],
            "text": f"{ds.open_now} open · {ds.fixed} fixed"
                    + (f" · +{ds.new_since_start} since start" if ds.new_since_start else "")
                    + (f" · {pending} pending" if pending else "")}


# ── fix-flow chips (spec 7.1) ─────────────────────────────────────────────
def chip_state(wf: Workflow, estate_id: str, host_type: str, plugin_id: str, device_key: Optional[str] = None) -> str:
    link = wf.risk_links.get((estate_id, host_type, plugin_id), False)
    if link is not False and (link is None or (device_key and device_key.lower() in link)
                              or (device_key is None and link)):
        if link is None or device_key is None or device_key.lower() in link:
            return "rr"
    t = wf.tracker.get((estate_id, host_type, plugin_id))
    if t is None:
        return "none"
    if t.status in (tracker_math.REMEDIATED, "Closed"):
        return "fixed"
    if t.it_team_at is not None:
        return "it"
    return "trk"
