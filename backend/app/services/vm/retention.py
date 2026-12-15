"""
Upload retention (spec 4.8, Addendum 1 §5): preview, then a confirmed delete.

Rules enforced on the server (not only in the UI):
  * an estate's latest upload is never deleted by retention (use Undo instead);
  * at least one upload of every Monday-Sunday week that has uploads is kept;
  * superseded versions an upload replaced go with it (they are its backups).

History integrity: the preview recalculates each affected estate's fix events
with and without the selected uploads. Every fix event that would change or
disappear (typically inferred fixes whose date would move to the next kept
upload, or findings that appeared and were fixed inside a deleted upload's
week) is preserved as a pin (vm_fix_pins) before the delete, so fixed dates,
time to fix and on time / late results stay as they were. Explicit Tenable
FIXED dates normally survive anyway (the kept upload's FIXED rows repeat them).

Known, documented limit: per-upload figures of deleted uploads (their open /
priority counts and "new" counts) are gone with them; trend lines become
weekly. A finding that appeared and disappeared inside deleted uploads keeps
its fix (pinned) but no longer counts as "new" in any remaining week.
Tracker items, IT hand-offs, risk register entries and links, decommissioned
devices, notes and audit logs are separate tables and are never touched.
"""
import hashlib
from collections import defaultdict
from datetime import datetime, timezone

from fastapi import HTTPException

from app.models.vm import VmFixPin, VmUpload
from app.services.vm import analysis, scoring


def _uploads(ctx, ids: list):
    codes = {e.id: e for e in ctx.estates}
    ups = []
    for uid in dict.fromkeys(ids):
        u = ctx.db.query(VmUpload).filter(VmUpload.id == uid, VmUpload.tenant_id == ctx.tenant_id,
                                          VmUpload.is_current.is_(True)).first()
        if u is None or u.estate_id not in codes:
            raise HTTPException(404, "Upload not found")
        ups.append(u)
    return ups, codes


def _token(ctx, ups) -> str:
    """Binds the confirmation to exactly these uploads and the current history."""
    est = sorted({u.estate_id for u in ups})
    cur = ctx.db.query(VmUpload.id).filter(VmUpload.estate_id.in_(est), VmUpload.is_current.is_(True)).all()
    raw = "|".join([ctx.tenant_id] + sorted(u.id for u in ups) + sorted(c[0] for c in cur))
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def _fix_key(f):
    return (f["fixed_on"], f["kind"], f["time_to_fix"])


def preview(ctx, ids: list) -> dict:
    if not ids:
        raise HTTPException(422, "Tick at least one upload")
    ups, codes = _uploads(ctx, ids)
    chosen = {u.id for u in ups}
    problems, impact = [], {}
    by_estate = defaultdict(list)
    for u in ups:
        by_estate[u.estate_id].append(u)
    for eid, mine in by_estate.items():
        e = codes[eid]
        kind = mine[0].kind
        all_cur = ctx.db.query(VmUpload).filter(VmUpload.estate_id == eid, VmUpload.kind == kind,
                                                VmUpload.is_current.is_(True)).all()
        latest = max(all_cur, key=lambda u: (u.week_ending, u.created_at))
        if latest.id in chosen:
            problems.append(f"{e.code} {latest.week_ending}: the latest upload is always kept (use Undo to remove it)")
        weeks = defaultdict(list)
        for u in all_cur:
            weeks[scoring.week_key(u.week_ending)].append(u.id)
        for wk, uids in weeks.items():
            if set(uids) <= chosen:
                problems.append(f"{e.code} week of {wk}: every upload of the week is ticked; one must be kept")
        if kind != "weekly" or problems:
            continue
        before = analysis.estate_history(ctx.db, ctx, [e], raw=False).get(eid) or analysis._History()
        after = analysis.estate_history(ctx.db, ctx, [e], exclude_upload_ids=chosen, raw=False).get(eid) or analysis._History()
        fb = {f["finding_key"]: f for f in analysis.compute_fixes(before)}
        fa = {f["finding_key"]: f for f in analysis.compute_fixes(after)}
        changed = [f for k, f in fb.items() if k not in fa or _fix_key(fa[k]) != _fix_key(f)]
        impact[e.code] = {"uploads": len(mine), "fix_events": len(fb), "fix_events_to_pin": len(changed),
                          "explicit_unchanged": sum(1 for k, f in fb.items() if f["kind"] == "explicit"
                                                    and k in fa and _fix_key(fa[k]) == _fix_key(f)),
                          "_pins": changed}
    out = {"uploads": [{"id": u.id, "estate_code": codes[u.estate_id].code, "week_ending": u.week_ending,
                        "file_name": u.file_name, "kind": u.kind} for u in ups],
           "blocked": problems,
           "impact": {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in impact.items()},
           "kept": ["tracker items", "IT team hand-offs", "risk register and links", "decommissioned devices",
                    "notes", "audit log"]}
    if not problems:
        out["confirm_token"] = _token(ctx, ups)
    out["_impact"] = impact
    return out


def delete(ctx, ids: list, token: str) -> dict:
    p = preview(ctx, ids)
    if p["blocked"]:
        raise HTTPException(409, "; ".join(p["blocked"]))
    if not token or token != p.get("confirm_token"):
        raise HTTPException(409, "The preview is out of date or was not confirmed; preview again before deleting")
    codes = {e.id: e for e in ctx.estates}
    pinned = 0
    for code, imp in p["_impact"].items():
        e = next(x for x in ctx.estates if x.code == code)
        for f in imp["_pins"]:
            pin = ctx.db.query(VmFixPin).filter(VmFixPin.estate_id == e.id,
                                                VmFixPin.finding_key == f["finding_key"]).first()
            if pin is None:
                pin = VmFixPin(tenant_id=ctx.tenant_id, estate_id=e.id, finding_key=f["finding_key"])
                ctx.db.add(pin)
            for k in ("plugin_id", "asset_id", "severity", "host_type", "fixed_on", "kind", "time_to_fix"):
                setattr(pin, k, f[k])
            pin.plugin_name, pin.host = (f["plugin_name"] or "")[:512], (f["host"] or "")[:255]
            pin.reason = f"retention {datetime.now(timezone.utc).date()}"
            pinned += 1
    deleted = []
    for u in ctx.db.query(VmUpload).filter(VmUpload.id.in_([x["id"] for x in p["uploads"]])).all():
        chain, cur = [], u
        while cur is not None:
            chain.append(cur)
            cur = ctx.db.get(VmUpload, cur.replaces_upload_id) if cur.replaces_upload_id else None
        deleted.append({"estate_code": codes[u.estate_id].code, "week_ending": u.week_ending,
                        "file_name": u.file_name, "kind": u.kind})
        ctx.log("vm_upload", u.id, f"Deleted {codes[u.estate_id].code} {u.week_ending} ({u.file_name}) by retention",
                versions=len(chain))
        for c in chain:
            ctx.db.delete(c)
    ctx.log("retention", ctx.tenant_id, f"Retention: deleted {len(deleted)} upload(s), preserved {pinned} fix event(s)")
    ctx.db.commit()
    return {"deleted": deleted, "fix_events_preserved": pinned}
