"""Remediation workflow (spec 7): fix-flow chips, tracker, risk register,
device exclusions, estate rules, comments and change history."""
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from sqlalchemy import func

from app.models.vm import (ChangeLog, DeviceExclusion, EstateRule, Risk, RiskLink, TrackerComment, VmPlugin, VmUpload)
from app.models.vuln_tracker import TrackerEntry
from app.services.authz import TRACKER_READ_ALL, TRACKER_WRITE_ALL, has_permission
from app.services.vm import analysis, asset_metadata, risk_rules
from app.services.vm.scope import VmCtx, vm_context
from app.services.vm.tenable_csv import device_key

router = APIRouter(tags=["Vulnerability Manager"])
VALID_STATUS = ["Open", "In Progress", "Blocked", "Ticket Created", "Raised Internally",
                "Waiting for Input from TEM", "Remediated", "Risk Accepted", "Closed"]


def _now():
    return datetime.now(timezone.utc)


# ── tracker helpers ───────────────────────────────────────────────────────
def _visible_tracker(ctx: VmCtx):
    q = ctx.db.query(TrackerEntry).filter(TrackerEntry.tenant_id == ctx.tenant_id,
                                          TrackerEntry.estate_id.in_([e.id for e in ctx.estates]),
                                          TrackerEntry.host_type.isnot(None))
    if not has_permission(ctx.user, TRACKER_READ_ALL):          # P0 owner decision 2
        q = q.filter(TrackerEntry.assigned_user_id == ctx.user.id)
    return q


def _may_update_entry(ctx: VmCtx, t: TrackerEntry) -> None:
    if not ctx.admin and t.assigned_user_id != ctx.user.id and not has_permission(ctx.user, TRACKER_WRITE_ALL):
        raise HTTPException(403, "You can only update tracker items assigned to you")


def _get_entry(ctx: VmCtx, entry_id: str, write: bool = False) -> TrackerEntry:
    t = _visible_tracker(ctx).filter(TrackerEntry.id == entry_id).first()
    if t is None:
        raise HTTPException(404, "Tracker item not found")
    if write:
        ctx.by_id(t.estate_id, write=True)
        _may_update_entry(ctx, t)
    return t


def _open_devices(ctx: VmCtx, estate) -> dict:
    latest = analysis.latest_by_estate(analysis.current_uploads(ctx.db, [estate.id])).get(estate.id)
    out = defaultdict(set)
    if latest:
        corrections = asset_metadata.overrides(ctx.db, ctx.tenant_id, [estate.id])
        for r in analysis.load_rows(ctx.db, [latest.id]):
            asset_metadata.project_finding(r, corrections.get(r["asset_id"]))
            if r["state"] != "F" and r["risk_modified"] != "A":
                out[(r["host_type"], r["plugin_id"])].add((r["short_key"] or "").lower())
    return out


def _entry_out(t: TrackerEntry, codes: dict, open_now: Optional[set] = None) -> dict:
    d = {"id": t.id, "estate_id": t.estate_id, "estate_code": codes.get(t.estate_id), "host_type": t.host_type,
         "plugin_id": t.plugin_id, "plugin_name": t.plugin_name, "severity": t.severity, "status": t.status,
         "assigned_to": t.assigned_to, "assigned_user_id": t.assigned_user_id, "ticket_ref": t.ticket_ref,
         "change_ref": t.change_ref, "patching": t.patching, "alternative_control": t.alternative_control,
         "engineer_comment": t.engineer_comment, "solution": t.solution, "mark_untrack": bool(t.mark_untrack), "it_team": {"at": t.it_team_at, "by": t.it_team_by,
                                                             "note": t.it_team_note} if t.it_team_at else None,
         "mostly_fixed": t.mostly_fixed, "resolved_at": t.resolved_at, "dev_start": t.dev_start,
         "last_open": t.last_open, "created_at": t.created_at, "updated_at": t.updated_at,
         "tab": "Remediated" if t.status in ("Remediated", "Closed", "Risk Accepted")
         else "In progress" if t.status != "Open" else "Open"}
    if open_now is not None:
        d["devices"] = analysis.device_summary(t, open_now)
    return d


# ── fix-flow (spec 7.1) ───────────────────────────────────────────────────
class FixFlowIn(BaseModel):
    action: str        # track | send_it | untrack_it | accept_rr | remove_rr | stop_tracking
    estate_ids: List[str]            # one estate, or several for the "All" chip
    host_type: str = Field(pattern="^[SD]$")
    plugin_id: str = Field(pattern=r"^\d{1,10}$")
    device: Optional[str] = None     # device-aware chips
    risk_id: Optional[str] = None    # for accept_rr
    reason: Optional[str] = None
    note: Optional[str] = None


@router.post("/fixflow")
def fix_flow(body: FixFlowIn, ctx: VmCtx = Depends(vm_context)):
    results = []
    plugin = ctx.db.query(VmPlugin).filter(VmPlugin.tenant_id == ctx.tenant_id,
                                           VmPlugin.plugin_id == body.plugin_id).first()
    for eid in body.estate_ids:
        estate = ctx.by_id(eid, write=True)
        t = ctx.db.query(TrackerEntry).filter(TrackerEntry.estate_id == eid, TrackerEntry.host_type == body.host_type,
                                              TrackerEntry.plugin_id == body.plugin_id).first()
        if body.action in ("track", "send_it"):
            if t is None:
                t = TrackerEntry(tenant_id=ctx.tenant_id, estate_id=eid, host_type=body.host_type,
                                 plugin_id=body.plugin_id, plugin_name=(plugin.name if plugin else body.plugin_id)[:512],
                                 severity=plugin.severity if plugin else None, status="Open", count=0,
                                 risk_register=False, created_by=ctx.user.id, updated_by=ctx.user.id,
                                 assigned_user_id=ctx.user.id,
                                 assigned_to=ctx.user.full_name or ctx.user.email, device_keys=[])
                ctx.db.add(t)
                ctx.db.flush()
                open_now = _open_devices(ctx, estate).get((body.host_type, body.plugin_id), set())
                t.device_keys, t.dev_start, t.last_open = sorted(open_now), len(open_now), len(open_now)
                ctx.log("tracker", t.id, f"Added to remediation tracker ({estate.code})")
            if body.action == "send_it":
                _may_update_entry(ctx, t)       # same assigned-only rule as PATCH /tracker
                t.it_team_at, t.it_team_by, t.it_team_note = _now(), ctx.user.id, body.note
                if t.status == "Open":
                    t.status = "In Progress"
                ctx.log("tracker", t.id, "Sent to the client IT team", note=body.note)
        elif body.action == "untrack_it":
            if t is None:
                raise HTTPException(404, "Not tracked")
            _may_update_entry(ctx, t)
            t.it_team_at = t.it_team_by = t.it_team_note = None
            ctx.log("tracker", t.id, "Taken off the IT team list")
        elif body.action == "stop_tracking":
            if t is None:
                raise HTTPException(404, "Not tracked")
            ctx.require_admin()
            ctx.log("tracker", t.id, f"Stopped tracking {body.plugin_id} ({estate.code})")
            ctx.db.delete(t)
        elif body.action == "accept_rr":
            risk = ctx.db.query(Risk).filter(Risk.id == body.risk_id, Risk.tenant_id == ctx.tenant_id).with_for_update().first() \
                if body.risk_id else None
            if risk is None:
                raise HTTPException(422, "Choose the risk register entry this acceptance belongs to")
            link = ctx.db.query(RiskLink).filter(RiskLink.estate_id == eid, RiskLink.host_type == body.host_type,
                                                 RiskLink.plugin_id == body.plugin_id, RiskLink.tenant_id == ctx.tenant_id).with_for_update().first()
            if link and link.risk_id not in (None, risk.id):
                raise HTTPException(409, "Unlink the existing risk before changing the assignment")
            dev = device_key(body.device) if body.device else None
            if link is None:
                link = RiskLink(tenant_id=ctx.tenant_id, estate_id=eid, host_type=body.host_type,
                                plugin_id=body.plugin_id, risk_id=risk.id, reason=body.reason,
                                accepted_on=date.today(), review_by=date.today() + timedelta(days=180),
                                approved_by=ctx.user.full_name or ctx.user.email,
                                hosts=[dev] if dev else [], created_by=ctx.user.id)
                ctx.db.add(link)
                ctx.db.flush()
            elif dev:
                if link.hosts and dev not in link.hosts:
                    link.hosts = sorted(set(link.hosts) | {dev})
            else:
                link.hosts = []                       # accept every device
            link.risk_id = risk.id
            ctx.log("risk_link", link.id, f"Accepted {'device ' + dev if dev else 'every device'} "
                                          f"({estate.code}) under {risk.risk_code}")
        elif body.action == "remove_rr":
            link = ctx.db.query(RiskLink).filter(RiskLink.estate_id == eid, RiskLink.host_type == body.host_type,
                                                 RiskLink.plugin_id == body.plugin_id, RiskLink.tenant_id == ctx.tenant_id).with_for_update().first()
            if link is None:
                raise HTTPException(404, "Not on the risk register")
            dev = device_key(body.device) if body.device else None
            if dev and link.hosts:
                link.hosts = [h for h in link.hosts if h != dev]
                ctx.log("risk_link", link.id, f"Took {dev} off the risk register")
                if not link.hosts:
                    ctx.db.delete(link)
            else:
                ctx.log("risk_link", link.id, "Taken off the risk register")
                ctx.db.delete(link)
        else:
            raise HTTPException(422, "Unknown action")
        results.append({"estate_code": estate.code})
    ctx.db.commit()
    wf = analysis.load_workflow(ctx.db, ctx.tenant_id, [ctx.by_id(e) for e in body.estate_ids], ctx.settings)
    return {"states": {ctx.by_id(e).code: analysis.chip_state(wf, e, body.host_type, body.plugin_id, body.device)
                       for e in body.estate_ids}}


# ── tracker (spec 7.2, 8.2) ───────────────────────────────────────────────
@router.get("/nav-counts")
def nav_counts(estates: Optional[str] = Query(None), host_type: Optional[str] = None,
               ctx: VmCtx = Depends(vm_context)):
    """Cheap counts for the section menu and the upload status chips: tracker items
    the user can see, saved weekly uploads, and each estate's latest saved week."""
    sel = [e.id for e in ctx.select(estates)]
    tq = _visible_tracker(ctx).filter(TrackerEntry.estate_id.in_(sel))
    if host_type in ("S", "D", "O"):
        tq = tq.filter(TrackerEntry.host_type == host_type)
    rows = (ctx.db.query(VmUpload.estate_id, func.count(VmUpload.id), func.max(VmUpload.week_ending))
            .filter(VmUpload.tenant_id == ctx.tenant_id, VmUpload.estate_id.in_(sel), VmUpload.kind == "weekly",
                    VmUpload.is_current.is_(True))
            .group_by(VmUpload.estate_id).all())
    codes = {e.id: e.code for e in ctx.estates}
    return {"tracker": tq.count(), "uploads": sum(n for _, n, _ in rows),
            "latest": [{"estate_id": eid, "estate_code": codes.get(eid), "week_ending": wk.isoformat()}
                       for eid, _, wk in sorted(rows, key=lambda r: codes.get(r[0]) or "")]}


@router.get("/tracker")
def list_tracker(estates: Optional[str] = Query(None), host_type: Optional[str] = None,
                 tab: Optional[str] = None, severity: Optional[str] = None, mine: bool = False,
                 it_team: bool = False, ctx: VmCtx = Depends(vm_context)):
    sel = {e.id: e for e in ctx.select(estates)}
    q = _visible_tracker(ctx).filter(TrackerEntry.estate_id.in_(list(sel)))
    if host_type in ("S", "D", "O"):
        q = q.filter(TrackerEntry.host_type == host_type)
    if severity:
        q = q.filter(TrackerEntry.severity == severity)
    if mine:
        q = q.filter(TrackerEntry.assigned_user_id == ctx.user.id)
    if it_team:
        q = q.filter(TrackerEntry.it_team_at.isnot(None))
    entries = q.order_by(TrackerEntry.updated_at.desc()).all()
    opens = {eid: _open_devices(ctx, e) for eid, e in sel.items() if any(t.estate_id == eid for t in entries)}
    codes = {e.id: e.code for e in ctx.estates}
    out = [_entry_out(t, codes, opens.get(t.estate_id, {}).get((t.host_type, t.plugin_id), set())) for t in entries]
    if tab:
        out = [o for o in out if o["tab"] == tab]
    return {"items": out, "statuses": VALID_STATUS}


class TrackerPatch(BaseModel):
    status: Optional[str] = None
    ticket_ref: Optional[str] = Field(None, max_length=120)
    change_ref: Optional[str] = Field(None, max_length=120)
    patching: Optional[str] = Field(None, max_length=120)
    alternative_control: Optional[str] = Field(None, max_length=2000)
    engineer_comment: Optional[str] = Field(None, max_length=2000)
    solution: Optional[str] = Field(None, max_length=4000)
    assigned_user_id: Optional[str] = None


@router.patch("/tracker/{entry_id}")
def update_tracker(entry_id: str, body: TrackerPatch, ctx: VmCtx = Depends(vm_context)):
    t = _get_entry(ctx, entry_id, write=True)
    data = body.model_dump(exclude_unset=True)
    if "status" in data and data["status"] not in VALID_STATUS:
        raise HTTPException(422, f"Invalid status. Valid: {VALID_STATUS}")
    if "assigned_user_id" in data:
        ctx.require_admin()
        from app.api.tracker import _resolve_assignee
        data["assigned_user_id"], data["assigned_to"] = _resolve_assignee(ctx.db, ctx.tenant_id,
                                                                          data["assigned_user_id"], None)
    changes = []
    for k, v in data.items():
        if getattr(t, k) != v:
            changes.append(k)
            setattr(t, k, v)
    if data.get("status") == "Remediated" and t.resolved_at is None:
        t.resolved_at = _now()
    elif "status" in data and data["status"] != "Remediated":
        t.resolved_at, t.mostly_fixed = None, False
    t.updated_by = ctx.user.id
    if changes:
        ctx.log("tracker", t.id, "Updated " + ", ".join(changes), **{k: str(data[k]) for k in changes})
    ctx.db.commit()
    return _entry_out(t, {e.id: e.code for e in ctx.estates})


class TrackerBulkIn(BaseModel):
    ids: List[str] = Field(min_length=1, max_length=1000)
    action: str = Field(pattern="^(status|send_it|take_off_it|mark_untrack|unmark_untrack|assign|untrack)$")
    status: Optional[str] = None
    assigned_user_id: Optional[str] = None
    note: Optional[str] = Field(None, max_length=2000)


@router.get("/tracker/assignees")
def tracker_assignees(ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    from app.api.tracker import _assignee_candidates
    return [{"id": u.id, "name": u.full_name or u.email} for u in _assignee_candidates(ctx.db, ctx.tenant_id)]


@router.post("/tracker/bulk")
def bulk_tracker(body: TrackerBulkIn, ctx: VmCtx = Depends(vm_context)):
    """Addendum 2 §7: one handler for the tracker action bar. Every item is loaded
    through the same estate-write + assigned-only checks as a single update."""
    if body.action == "status" and body.status not in VALID_STATUS:
        raise HTTPException(422, f"Invalid status. Valid: {VALID_STATUS}")
    if body.action in ("assign", "untrack"):
        ctx.require_admin()
    assignee = None
    if body.action == "assign":
        from app.api.tracker import _resolve_assignee
        assignee = _resolve_assignee(ctx.db, ctx.tenant_id, body.assigned_user_id, None) \
            if body.assigned_user_id else (None, None)
    entries = [_get_entry(ctx, i, write=True) for i in dict.fromkeys(body.ids)]
    done = skipped = 0
    for t in entries:
        if body.action == "status":
            if t.status == body.status:
                skipped += 1
                continue
            t.status, t.mostly_fixed = body.status, False
            t.resolved_at = _now() if body.status == "Remediated" else None
            ctx.log("tracker", t.id, f"set status to {body.status}")
        elif body.action == "send_it":
            if t.it_team_at:
                skipped += 1
                continue
            t.it_team_at, t.it_team_by, t.it_team_note = _now(), ctx.user.id, body.note
            ctx.log("tracker", t.id, "Sent to the client IT team", note=body.note)
        elif body.action == "take_off_it":
            if not t.it_team_at:
                skipped += 1
                continue
            t.it_team_at = t.it_team_by = t.it_team_note = None
            ctx.log("tracker", t.id, "took it off the IT team list")
        elif body.action in ("mark_untrack", "unmark_untrack"):
            t.mark_untrack = body.action == "mark_untrack"
            ctx.log("tracker", t.id, "Marked to untrack" if t.mark_untrack else "Unmarked for untrack")
        elif body.action == "assign":
            t.assigned_user_id, t.assigned_to = assignee
            ctx.log("tracker", t.id, f"Assigned to {t.assigned_to or 'nobody'}")
        elif body.action == "untrack":
            ctx.log("tracker", t.id, f"Stopped tracking {t.plugin_id}")
            ctx.db.delete(t)
        if body.action != "untrack":
            t.updated_by = ctx.user.id
        done += 1
    ctx.db.commit()
    return {"done": done, "skipped": skipped}


class CommentIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


@router.post("/tracker/{entry_id}/comments", status_code=201)
def add_comment(entry_id: str, body: CommentIn, ctx: VmCtx = Depends(vm_context)):
    t = _get_entry(ctx, entry_id, write=True)
    c = TrackerComment(tenant_id=ctx.tenant_id, entry_id=t.id, author_id=ctx.user.id, text=body.text.strip())
    ctx.db.add(c)
    ctx.log("tracker", t.id, "Comment added")
    ctx.db.commit()
    return {"id": c.id}


@router.get("/tracker/{entry_id}/history")
def tracker_history(entry_id: str, ctx: VmCtx = Depends(vm_context)):
    from app.models.user import User

    t = _get_entry(ctx, entry_id)
    names = {u.id: (u.full_name or u.email) for u in ctx.db.query(User).filter(User.tenant_id.in_([ctx.tenant_id]) |
                                                                                User.tenant_id.is_(None))}
    comments = ctx.db.query(TrackerComment).filter(TrackerComment.entry_id == t.id).order_by(TrackerComment.created_at)
    log = ctx.db.query(ChangeLog).filter(ChangeLog.tenant_id == ctx.tenant_id, ChangeLog.entity_type == "tracker",
                                         ChangeLog.entity_id == t.id).order_by(ChangeLog.created_at)
    return {"comments": [{"by": names.get(c.author_id), "at": c.created_at, "text": c.text} for c in comments],
            "log": [{"by": names.get(l.actor_id), "at": l.created_at, "what": l.action} for l in log]}


# ── risk register (spec 7.3) ──────────────────────────────────────────────
def _link_out(link: RiskLink, codes: dict) -> dict:
    return {"id": link.id, "estate_code": codes.get(link.estate_id), "host_type": link.host_type,
            "plugin_id": link.plugin_id, "hosts": link.hosts, "reason": link.reason, "accepted_on": link.accepted_on,
            "review_by": link.review_by, "approved_by": link.approved_by, "ref": link.ref,
            "alt_control": link.alt_control}


def _risk_out(r: Risk, links: list, codes: dict) -> dict:
    return {"id": r.id, "risk_code": r.risk_code, "fields": r.fields,
            "calculated": risk_rules.calculated(r.fields or {}, date.today()),
            "is_acceptance": risk_rules.is_acceptance((r.fields or {}).get("response")),
            "links": [_link_out(link, codes) for link in links]}


@router.get("/risks")
def list_risks(ctx: VmCtx = Depends(vm_context)):
    codes = {e.id: e.code for e in ctx.estates}
    links = defaultdict(list)
    for l in ctx.db.query(RiskLink).filter(RiskLink.tenant_id == ctx.tenant_id, RiskLink.estate_id.in_(list(codes))):
        links[l.risk_id].append(l)
    risks = ctx.db.query(Risk).filter(Risk.tenant_id == ctx.tenant_id).order_by(Risk.risk_code).all()
    return {"columns": risk_rules.RK_COLS + risk_rules.CALCULATED,
            "risks": [_risk_out(r, links.get(r.id, []), codes) for r in risks],
            "unlinked": [_link_out(link, codes) for link in links.get(None, [])]}


class RiskIn(BaseModel):
    fields: dict


def _require_risk_write(ctx: VmCtx, risk_id: Optional[str] = None) -> None:
    """Risk register changes need write access; changing an existing risk needs
    write access to every estate that has findings accepted under it."""
    if ctx.admin:
        return
    if not ctx.writable:
        raise HTTPException(403, "You have read-only access")
    if risk_id:
        for (eid,) in ctx.db.query(RiskLink.estate_id).filter(RiskLink.risk_id == risk_id,
                                                              RiskLink.tenant_id == ctx.tenant_id):
            if eid not in ctx.writable:
                raise HTTPException(403, "This risk covers estates you cannot change")


def _clean_fields(fields: dict) -> dict:
    return {k: str(v)[:4000] for k, v in fields.items() if k in risk_rules.KEYS and v not in (None, "")}


@router.post("/risks", status_code=201)
def create_risk(body: RiskIn, ctx: VmCtx = Depends(vm_context)):
    _require_risk_write(ctx)
    f = _clean_fields(body.fields)
    if not f.get("risk_id"):
        raise HTTPException(422, "Risk ID is required")
    if ctx.db.query(Risk).filter(Risk.tenant_id == ctx.tenant_id, Risk.risk_code == f["risk_id"]).first():
        raise HTTPException(409, "Risk ID already exists")
    r = Risk(tenant_id=ctx.tenant_id, risk_code=f["risk_id"], fields=f, created_by=ctx.user.id,
             updated_by=ctx.user.id)
    ctx.db.add(r)
    ctx.db.flush()
    ctx.log("risk", r.id, f"Created risk {r.risk_code}")
    ctx.db.commit()
    return _risk_out(r, [], {})


@router.patch("/risks/{risk_id}")
def update_risk(risk_id: str, body: RiskIn, ctx: VmCtx = Depends(vm_context)):
    r = ctx.db.query(Risk).filter(Risk.id == risk_id, Risk.tenant_id == ctx.tenant_id).with_for_update().first()
    if r is None:
        raise HTTPException(404, "Risk not found")
    _require_risk_write(ctx, r.id)
    f = {**(r.fields or {}), **_clean_fields(body.fields)}
    f["risk_id"] = r.risk_code
    r.fields, r.updated_by = f, ctx.user.id
    ctx.log("risk", r.id, "Updated " + ", ".join(sorted(_clean_fields(body.fields))))
    ctx.db.commit()
    return _risk_out(r, [], {})


@router.delete("/risks/{risk_id}")
def delete_risk(risk_id: str, ctx: VmCtx = Depends(vm_context)):
    """Reference §12 (data-rkdel, two-click): delete a risk and the plugin links accepted under it."""
    r = ctx.db.query(Risk).filter(Risk.id == risk_id, Risk.tenant_id == ctx.tenant_id).with_for_update().first()
    if r is None:
        raise HTTPException(404, "Risk not found")
    _require_risk_write(ctx, r.id)
    n = 0
    for l in ctx.db.query(RiskLink).filter(RiskLink.risk_id == r.id, RiskLink.tenant_id == ctx.tenant_id):
        ctx.log("risk_link", l.id, f"Removed with risk {r.risk_code}")
        ctx.db.delete(l)
        n += 1
    ctx.log("risk", r.id, f"Deleted risk {r.risk_code} ({n} plugin links removed)")
    ctx.db.delete(r)
    ctx.db.commit()
    return {"deleted": risk_id, "links_removed": n}


class PasteIn(BaseModel):
    text: str = Field(max_length=2_000_000)


@router.post("/risks/paste")
def paste_risks(body: PasteIn, ctx: VmCtx = Depends(vm_context)):
    _require_risk_write(ctx)
    added = updated = 0
    for rec in risk_rules.parse_pasted(body.text):
        f = _clean_fields(rec)
        r = ctx.db.query(Risk).filter(Risk.tenant_id == ctx.tenant_id, Risk.risk_code == f["risk_id"]).with_for_update().first()
        if r is None:
            ctx.db.add(Risk(tenant_id=ctx.tenant_id, risk_code=f["risk_id"], fields=f, created_by=ctx.user.id,
                            updated_by=ctx.user.id))
            added += 1
        else:
            _require_risk_write(ctx, r.id)
            r.fields, r.updated_by = {**(r.fields or {}), **f}, ctx.user.id
            updated += 1
    ctx.log("risk", ctx.tenant_id, f"Pasted risk register rows: {added} added, {updated} updated")
    ctx.db.commit()
    return {"added": added, "updated": updated}


class LinkPatch(BaseModel):
    reason: Optional[str] = None
    approved_by: Optional[str] = None
    review_by: Optional[date] = None
    alt_control: Optional[str] = None
    ref: Optional[str] = None
    hosts: Optional[List[str]] = Field(None, max_length=2000)   # [] = every device


@router.patch("/risk-links/{link_id}")
def update_link(link_id: str, body: LinkPatch, ctx: VmCtx = Depends(vm_context)):
    l = ctx.db.query(RiskLink).filter(RiskLink.id == link_id, RiskLink.tenant_id == ctx.tenant_id).first()
    if l is None:
        raise HTTPException(404, "Link not found")
    ctx.by_id(l.estate_id, write=True)
    for k, v in body.model_dump(exclude_unset=True).items():
        if k == "hosts":
            v = sorted({device_key(h) for h in (v or []) if str(h).strip()})
        setattr(l, k, v)
    ctx.log("risk_link", l.id, "Updated")
    ctx.db.commit()
    return {"id": l.id}


class ExistingRiskIn(BaseModel):
    risk_id: str = Field(min_length=1, max_length=64)


@router.put("/risk-links/{link_id}/risk")
def attach_existing_risk(link_id: str, body: ExistingRiskIn, ctx: VmCtx = Depends(vm_context)):
    query = ctx.db.query(RiskLink).filter(RiskLink.id == link_id, RiskLink.tenant_id == ctx.tenant_id)
    link = query.first()
    if link is None:
        raise HTTPException(404, "Link not found")
    estate = ctx.by_id(link.estate_id, write=True)
    risk = (ctx.db.query(Risk).filter(Risk.id == body.risk_id, Risk.tenant_id == ctx.tenant_id)
            .with_for_update().first())
    if risk is None:
        raise HTTPException(404, "Risk not found")
    link = query.populate_existing().with_for_update().first()
    if link is None:
        raise HTTPException(404, "Link not found")
    if link.risk_id == risk.id:
        return {"id": link.id, "risk_id": risk.id}
    if link.risk_id is not None:
        raise HTTPException(409, "Unlink the existing risk before changing the assignment")
    link.risk_id = risk.id
    if link.accepted_on is None and risk_rules.is_acceptance((risk.fields or {}).get("response")):
        link.accepted_on = date.today()
    ctx.log("risk_link", link.id, f"Linked plugin {link.plugin_id} to risk {risk.risk_code}", estate=estate.code)
    ctx.db.commit()
    return {"id": link.id, "risk_id": risk.id}


# ── devices: decommissioned / manual fix / keep-out (spec 7.4, 8.2) ───────
class ExclusionIn(BaseModel):
    estate_id: str
    kind: str = Field(pattern="^(decommissioned|manual_fix|keep_out)$")
    device: str = Field(min_length=1, max_length=255)
    plugin_ids: List[str] = []
    effective_on: date
    reason: Optional[str] = Field(None, max_length=2000)


@router.get("/exclusions")
def list_exclusions(estates: Optional[str] = Query(None), kind: Optional[str] = None,
                    ctx: VmCtx = Depends(vm_context)):
    sel = ctx.select(estates)
    codes = {e.id: e.code for e in sel}
    q = ctx.db.query(DeviceExclusion).filter(DeviceExclusion.estate_id.in_(list(codes)))
    if kind:
        q = q.filter(DeviceExclusion.kind == kind)
    rows, _, _ = analysis.snapshot(ctx.db, ctx, sel, raw=False)   # rules page: always Applied
    impact = defaultdict(int)
    for r in rows:
        if r["status"] in (analysis.FIXED, analysis.EXCLUDED) and r["reason"] in (
                "Decommissioned", "Marked fixed by hand", "Kept out of this estate"):
            impact[(r["estate_id"], (r["short_key"] or "").lower())] += 1
    return [{"id": x.id, "estate_code": codes[x.estate_id], "kind": x.kind, "device_key": x.device_key,
             "match_text": x.match_text, "plugin_ids": x.plugin_ids, "effective_on": x.effective_on,
             "until_week": x.until_week, "reason": x.reason, "created_at": x.created_at,
             "findings_cleared": impact.get((x.estate_id, x.device_key), 0)} for x in q.order_by(DeviceExclusion.created_at.desc())]


@router.post("/exclusions", status_code=201)
def add_exclusion(body: ExclusionIn, ctx: VmCtx = Depends(vm_context)):
    estate = ctx.by_id(body.estate_id, write=True)
    key = device_key(body.device)
    until = None
    if body.kind == "manual_fix":
        if not body.plugin_ids or not all(p.isdigit() for p in body.plugin_ids):
            raise HTTPException(422, "Marking fixed by hand needs the plugin IDs that were fixed")
        latest = analysis.latest_by_estate(analysis.current_uploads(ctx.db, [estate.id])).get(estate.id)
        until = latest.week_ending if latest else body.effective_on   # until the next upload (spec 6.3 #5)
    x = DeviceExclusion(tenant_id=ctx.tenant_id, estate_id=estate.id, kind=body.kind, device_key=key,
                        match_text=body.device, plugin_ids=body.plugin_ids, effective_on=body.effective_on,
                        until_week=until, reason=body.reason, created_by=ctx.user.id)
    ctx.db.add(x)
    ctx.db.flush()
    ctx.log("exclusion", x.id, f"{body.kind.replace('_', ' ').title()}: {key} ({estate.code})", reason=body.reason)
    ctx.db.commit()
    return {"id": x.id, "device_key": key}


class MarkFixedIn(BaseModel):
    items: List[dict]          # [{"estate_id", "device", "plugin_id"}], e.g. ticked search rows
    effective_on: date
    reason: Optional[str] = Field(None, max_length=2000)


@router.post("/exclusions/mark-fixed", status_code=201)
def bulk_mark_fixed(body: MarkFixedIn, ctx: VmCtx = Depends(vm_context)):
    """Tick rows -> 'Mark fixed' (spec 8.2): one manual-fix entry per device,
    lasting until the next upload shows Tenable's own view."""
    groups = defaultdict(set)
    for it in body.items[:5000]:
        pid = str(it.get("plugin_id", ""))
        if not pid.isdigit() or not it.get("device"):
            raise HTTPException(422, "Each row needs a device and a numeric plugin_id")
        groups[(it.get("estate_id"), device_key(it["device"]))].add(pid)
    created = 0
    for (eid, key), pids in groups.items():
        estate = ctx.by_id(eid, write=True)
        latest = analysis.latest_by_estate(analysis.current_uploads(ctx.db, [estate.id])).get(estate.id)
        x = DeviceExclusion(tenant_id=ctx.tenant_id, estate_id=estate.id, kind="manual_fix", device_key=key,
                            match_text=key, plugin_ids=sorted(pids), effective_on=body.effective_on,
                            until_week=latest.week_ending if latest else body.effective_on, reason=body.reason,
                            created_by=ctx.user.id)
        ctx.db.add(x)
        ctx.db.flush()
        ctx.log("exclusion", x.id, f"Marked fixed by hand: {key} ({estate.code}) plugins {', '.join(sorted(pids))}")
        created += 1
    ctx.db.commit()
    return {"created": created}


@router.delete("/exclusions/{exclusion_id}")
def remove_exclusion(exclusion_id: str, ctx: VmCtx = Depends(vm_context)):
    x = ctx.db.query(DeviceExclusion).filter(DeviceExclusion.id == exclusion_id,
                                             DeviceExclusion.tenant_id == ctx.tenant_id).first()
    if x is None:
        raise HTTPException(404, "Not found")
    ctx.by_id(x.estate_id, write=True)
    ctx.log("exclusion", x.id, f"Removed {x.kind} for {x.device_key}")
    ctx.db.delete(x)
    ctx.db.commit()
    return {"deleted": 1}


# ── estate rules ──────────────────────────────────────────────────────────
class RuleIn(BaseModel):
    estate_id: str
    rule_type: str = Field(pattern="^(accepted_risk|scheduled_exclusion)$")
    plugin_pattern: Optional[str] = Field(None, max_length=255)
    host_pattern: Optional[str] = Field(None, max_length=255)
    note: Optional[str] = Field(None, max_length=2000)


@router.get("/rules")
def list_rules(estates: Optional[str] = Query(None), ctx: VmCtx = Depends(vm_context)):
    codes = {e.id: e.code for e in ctx.select(estates)}
    return [{"id": r.id, "estate_code": codes[r.estate_id], "rule_type": r.rule_type,
             "plugin_pattern": r.plugin_pattern, "host_pattern": r.host_pattern, "note": r.note}
            for r in ctx.db.query(EstateRule).filter(EstateRule.estate_id.in_(list(codes)))]


@router.post("/rules", status_code=201)
def add_rule(body: RuleIn, ctx: VmCtx = Depends(vm_context)):
    estate = ctx.by_id(body.estate_id, write=True)
    if not (body.plugin_pattern or body.host_pattern):
        raise HTTPException(422, "Give a plugin name pattern, a host pattern, or both")
    r = EstateRule(tenant_id=ctx.tenant_id, estate_id=estate.id, rule_type=body.rule_type,
                   plugin_pattern=body.plugin_pattern, host_pattern=body.host_pattern, note=body.note,
                   created_by=ctx.user.id)
    ctx.db.add(r)
    ctx.db.flush()
    ctx.log("rule", r.id, f"Added {body.rule_type} rule ({estate.code})")
    ctx.db.commit()
    return {"id": r.id}


@router.delete("/rules/{rule_id}")
def delete_rule(rule_id: str, ctx: VmCtx = Depends(vm_context)):
    r = ctx.db.query(EstateRule).filter(EstateRule.id == rule_id, EstateRule.tenant_id == ctx.tenant_id).first()
    if r is None:
        raise HTTPException(404, "Not found")
    ctx.by_id(r.estate_id, write=True)
    ctx.log("rule", r.id, "Removed rule")
    ctx.db.delete(r)
    ctx.db.commit()
    return {"deleted": 1}
