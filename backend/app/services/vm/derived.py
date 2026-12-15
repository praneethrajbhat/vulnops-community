"""
Stored trend points and fix events (spec 6.4, 6.5) so history pages do not
re-read every snapshot on each request.

The figures are produced by the SAME calculation code as before
(analysis.estate_history -> analysis.trend / analysis.compute_fixes over the
full history); this module only stores and reads them. Each estate's stored
figures carry `inputs_key`, a digest of everything that calculation reads for
that estate. When the live key differs (a new upload, a risk acceptance, an
exclusion, a tracker status change, a settings change...), the figures are
stale: readers get the last stored figures marked `updating` while a
background refresh rebuilds them, or, when nothing has ever been stored, a
live calculation.
"""
import hashlib
import json
import time
import uuid
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from psycopg2.extras import execute_values
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.models.vm import VmDerivedState
from app.services.vm import analysis

VERSION = "8"                      # bump when the calculation changes
VARIANTS = {"A": None, "S": "S", "D": "D", "O": "O"}
# Rules: Raw (as Tenable) figures are stored beside the Applied ones, under the
# lower-case variant (variant is one character).
RAW_VARIANTS = {"a": None, "s": "S", "d": "D", "o": "O"}
REQUEST_TTL = timedelta(minutes=15)

_KEY_SQL = text("""
SELECT md5(concat_ws('|',
  (SELECT string_agg(id || ':' || week_ending, ',' ORDER BY id) FROM vm_uploads
     WHERE estate_id = :e AND kind = 'weekly' AND is_current),
  (SELECT md5(string_agg(concat_ws(';', plugin_id, name, family, severity, cvss, vpr, epss, kev, exploit,
                                    patch_published, unsupported, cves), ',' ORDER BY plugin_id))
     FROM vm_plugins WHERE tenant_id = :t),
  (SELECT string_agg(concat_ws(';', l.id, l.host_type, l.plugin_id, l.risk_id, l.hosts::text,
                               r.fields->>'response'), ',' ORDER BY l.id)
     FROM vm_risk_links l LEFT JOIN vm_risks r ON r.id = l.risk_id WHERE l.estate_id = :e),
  (SELECT string_agg(to_jsonb(x)::text, ',' ORDER BY x.id) FROM vm_estate_rules x WHERE x.estate_id = :e),
  (SELECT string_agg(concat_ws(';', id, kind, device_key, plugin_ids::text, effective_on, until_week), ','
                     ORDER BY id) FROM vm_device_exclusions WHERE estate_id = :e),
  (SELECT string_agg(concat_ws(';', id, host_type, plugin_id, status, mostly_fixed, resolved_at), ','
                     ORDER BY id) FROM vuln_tracker WHERE estate_id = :e AND host_type IS NOT NULL),
  (SELECT string_agg(concat_ws(';', finding_key, fixed_on, kind), ',' ORDER BY finding_key) FROM vm_fix_pins
     WHERE estate_id = :e),
  (SELECT string_agg(to_jsonb(c)::text, ',' ORDER BY c.id) FROM vm_asset_corrections c WHERE c.estate_id = :e AND c.tenant_id = :t),
  CAST(:settings AS text), CAST(:version AS text)))
""")


def inputs_key(db: Session, tenant_id: str, estate_id: str, settings: dict) -> str:
    s = json.dumps({"epss_min": analysis.exploitable_epss(settings),
                    "client_it": sorted(settings.get("client_it_desktop_estates", [])),
                    "estate": estate_id}, sort_keys=True)
    return db.execute(_KEY_SQL, {"e": estate_id, "t": tenant_id, "settings": s, "version": VERSION}).scalar()


class _Ctx:
    def __init__(self, tenant_id: str, settings: dict):
        self.tenant_id, self.settings = tenant_id, settings


def _now():
    return datetime.now(timezone.utc)


def _jsonable(p: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, date) else v) for k, v in p.items()}


def refresh(db: Session, tenant_id: str, estate, settings: dict, force: bool = False) -> bool:
    """Rebuild one estate's stored figures if its inputs changed. Serialised per
    estate with a transaction-level advisory lock. Returns True if rebuilt."""
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('vm_derived:' || :e))"), {"e": estate.id})
    key = inputs_key(db, tenant_id, estate.id, settings)
    st = db.query(VmDerivedState).filter(VmDerivedState.estate_id == estate.id).first()
    if st is not None and st.inputs_key == key and not force:
        db.commit()
        return False
    t0 = time.time()
    points, fixes = [], []
    for raw, variants in ((False, VARIANTS), (True, RAW_VARIANTS)):
        hist = (analysis.estate_history(db, _Ctx(tenant_id, settings), [estate], raw=raw).get(estate.id)
                or analysis._History())
        for v, ht in variants.items():
            h = analysis._History((u, analysis.filter_host_type(rows, ht)) for u, rows in hist) if ht else hist
            h.prior_explicit = getattr(hist, "prior_explicit", frozenset())
            h.pins = [p for p in getattr(hist, "pins", ()) if not ht or p["host_type"] == ht]
            for p in analysis.trend(h):
                points.append((str(uuid.uuid4()), tenant_id, estate.id, p["upload_id"], v, p["week_ending"],
                               json.dumps(_jsonable(p))))
            for f in analysis.compute_fixes(h):
                fixes.append((str(uuid.uuid4()), tenant_id, estate.id, v, f["finding_key"], f["plugin_id"],
                              (f["plugin_name"] or "")[:512], f["asset_id"], (f["host"] or "")[:255], f["severity"],
                              f["host_type"], f["fixed_on"], f["kind"], f["time_to_fix"], None))
    db.execute(text("DELETE FROM vm_trend_points WHERE estate_id = :e"), {"e": estate.id})
    db.execute(text("DELETE FROM vm_fix_events WHERE estate_id = :e"), {"e": estate.id})
    raw = db.connection().connection.cursor()
    now = _now()
    if points:
        execute_values(raw, "INSERT INTO vm_trend_points (id, tenant_id, estate_id, upload_id, variant, "
                            "week_ending, data, created_at, updated_at) VALUES %s",
                       [p + (now, now) for p in points], page_size=1000)
    if fixes:
        execute_values(raw, "INSERT INTO vm_fix_events (id, tenant_id, estate_id, variant, finding_key, "
                            "plugin_id, plugin_name, asset_id, host, severity, host_type, fixed_on, kind, "
                            "time_to_fix, met, created_at, updated_at) VALUES %s",
                       [f + (now, now) for f in fixes], page_size=5000)
    if st is None:
        st = VmDerivedState(tenant_id=tenant_id, estate_id=estate.id)
        db.add(st)
    st.inputs_key, st.computed_at, st.seconds = key, now, round(time.time() - t0, 2)
    db.commit()
    return True


def request_refresh(db: Session, tenant_id: str, estates: list, keys: Optional[dict] = None, settings=None):
    """Queue a background rebuild for estates whose inputs changed (at most one
    request per estate and key every 15 minutes)."""
    from app.tasks.vm_tasks import refresh_derived

    todo = []
    for e in estates:
        key = (keys or {}).get(e.id) or inputs_key(db, tenant_id, e.id, settings or {})
        st = db.query(VmDerivedState).filter(VmDerivedState.estate_id == e.id).first()
        if st is not None and st.inputs_key == key:
            continue
        if st is not None and st.requested_key == key and st.requested_at and _now() - st.requested_at < REQUEST_TTL:
            continue
        if st is None:
            st = VmDerivedState(tenant_id=tenant_id, estate_id=e.id)
            db.add(st)
        st.requested_key, st.requested_at = key, _now()
        todo.append(e.id)
    db.commit()
    for eid in todo:
        refresh_derived.delay(tenant_id, eid)
    return todo


def _restore(d: dict) -> dict:
    out = dict(d)
    out["week_ending"] = date.fromisoformat(d["week_ending"])
    return out


def history(db: Session, ctx, estates: list, host_type: Optional[str], since: Optional[date]) -> dict:
    """Per estate id: {"points": [...], "fixes": [...], "updating": bool, "live": bool}.

    Stored figures are used when present (marked `updating` if their inputs
    changed since, with a rebuild queued); estates never computed yet are
    calculated live (windowed) and queued."""
    variant = host_type if host_type in ("S", "D", "O") else "A"
    raw = analysis.rules_raw(ctx)
    if raw:
        variant = variant.lower()
    ids = [e.id for e in estates]
    out = {}
    if not ids:
        return out
    if getattr(ctx, "subdivision_assets", None) is not None:
        live = analysis.estate_history(db, ctx, estates, host_type, since=since)
        return {e.id: {"points": analysis.trend(live.get(e.id, [])),
                       "fixes": analysis.compute_fixes(live.get(e.id, [])),
                       "updating": False, "live": True} for e in estates}
    keys = {e.id: inputs_key(db, ctx.tenant_id, e.id, ctx.settings) for e in estates}
    states = {s.estate_id: s for s in db.query(VmDerivedState).filter(VmDerivedState.estate_id.in_(ids))}
    stored = [e for e in estates if states.get(e.id) is not None and states[e.id].inputs_key]
    stale = [e for e in estates if states.get(e.id) is None or states[e.id].inputs_key != keys[e.id]]
    if stored:
        sids = [e.id for e in stored]
        pts = defaultdict(list)
        for eid, data in db.execute(text(
                "SELECT estate_id, data FROM vm_trend_points WHERE estate_id = ANY(:ids) AND variant = :v "
                "ORDER BY week_ending"), {"ids": sids, "v": variant}):
            pts[eid].append(_restore(data))
        fx = defaultdict(list)
        q = ("SELECT estate_id, finding_key, plugin_id, plugin_name, asset_id, host, severity, host_type, fixed_on, "
             "kind, time_to_fix FROM vm_fix_events WHERE estate_id = ANY(:ids) AND variant = :v")
        params = {"ids": sids, "v": variant}
        if since is not None:
            q += " AND fixed_on >= :since"
            params["since"] = since
        for r in db.execute(text(q), params):
            fx[r.estate_id].append(dict(r._mapping))
        if raw or host_type == "O":  # variant may not have been computed yet
            stored = [e for e in stored if pts.get(e.id)]
        for e in stored:
            if any("high_priority" not in point for point in pts[e.id]):
                continue
            out[e.id] = {"points": pts.get(e.id, []), "fixes": fx.get(e.id, []),
                         "updating": e in stale, "live": False}
    missing = [e for e in estates if e.id not in out]
    if missing:
        live = analysis.estate_history(db, ctx, missing, host_type, since=since)
        for e in missing:
            h = live.get(e.id, analysis._History())
            out[e.id] = {"points": analysis.trend(h) if h else [], "fixes": analysis.compute_fixes(h) if h else [],
                         "updating": True, "live": True}
    if stale:
        request_refresh(db, ctx.tenant_id, stale, keys)
    return out
