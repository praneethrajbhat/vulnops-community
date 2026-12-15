"""
tracker.py — API endpoints for the Vulnerability Tracker (operational management).

Tracker tenants: labels like CLOUD, OPS, ENG that admins can add/edit/delete.
Tracker entries: the actual tracked vulns with status, assignee, comments, etc.
"""
from typing import Optional, List
from datetime import date as date_type
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from pydantic import BaseModel

from app.database import get_db
from app.dependencies import get_current_user, get_effective_tenant_id
from app.models.user import User
from app.models.vuln_tracker import TrackerEntry, TrackerTenant
from app.models.vulnerability import VulnerabilityFinding
from app.config import get_settings
from app.services.authz import (
    TRACKER_READ_ALL, TRACKER_WRITE_ALL, has_permission, is_admin, require_admin,
)

router = APIRouter(prefix="/tracker", tags=["Tracker"])

VALID_STATUSES = [
    "Open", "In Progress", "Blocked", "Ticket Created",
    "Raised Internally", "Waiting for Input from TEM",
    "Remediated", "Risk Accepted", "Closed",
]


# ── Sanitisation ──────────────────────────────────────────────────────────────
import re as _re

_MAX_FIELD_LEN = 2000
_FORMULA_INJECTION_RE = _re.compile(r'^[=+\-@\t\r]')

def _sanitize_str(val: str | None, max_len: int = _MAX_FIELD_LEN) -> str | None:
    """Strip formula injection prefixes, null bytes, and enforce length limits."""
    if val is None:
        return None
    val = val.replace("\x00", "")  # null bytes
    val = val.strip()
    if _FORMULA_INJECTION_RE.match(val):
        val = "'" + val  # prefix with apostrophe to neutralise formula injection
    if len(val) > max_len:
        val = val[:max_len]
    return val

def _sanitize_plugin_id(val: str | None) -> str | None:
    """Plugin ID should be numeric only."""
    if val is None:
        return None
    val = val.strip()
    if not val:
        return None
    # Strip anything that isn't a digit
    cleaned = _re.sub(r"[^0-9]", "", val)
    return cleaned[:32] if cleaned else None


# ── Schemas ───────────────────────────────────────────────────────────────────

class TrackerTenantOut(BaseModel):
    id: str
    name: str
    created_at: str
    class Config:
        from_attributes = True


class TrackerTenantCreate(BaseModel):
    name: str


class TrackerTenantUpdate(BaseModel):
    name: str


class TrackerEntryOut(BaseModel):
    id: str
    tracker_tenant_id: Optional[str]
    tracker_tenant_name: Optional[str]
    plugin_id: Optional[str]
    plugin_name: str
    solution: Optional[str]
    count: Optional[int]
    assigned_to: Optional[str]
    assigned_user_id: Optional[str] = None
    engineer_comment: Optional[str]
    status: str
    blocker_comment: Optional[str]
    risk_register: bool
    alternative_control: Optional[str]
    date_identified: Optional[str]
    target_fix_date: Optional[str]
    date_resolved: Optional[str]
    created_at: str
    updated_at: str
    class Config:
        from_attributes = True


class TrackerEntryCreate(BaseModel):
    tracker_tenant_id: Optional[str] = None
    plugin_id: Optional[str] = None
    plugin_name: str
    solution: Optional[str] = None
    count: Optional[int] = 0
    assigned_to: Optional[str] = None
    assigned_user_id: Optional[str] = None
    engineer_comment: Optional[str] = None
    status: str = "Open"
    blocker_comment: Optional[str] = None
    risk_register: bool = False
    alternative_control: Optional[str] = None
    date_identified: Optional[date_type] = None
    target_fix_date: Optional[date_type] = None
    date_resolved: Optional[date_type] = None


class TrackerEntryUpdate(BaseModel):
    tracker_tenant_id: Optional[str] = None
    plugin_id: Optional[str] = None
    plugin_name: Optional[str] = None
    solution: Optional[str] = None
    count: Optional[int] = None
    assigned_to: Optional[str] = None
    assigned_user_id: Optional[str] = None
    engineer_comment: Optional[str] = None
    status: Optional[str] = None
    blocker_comment: Optional[str] = None
    risk_register: Optional[bool] = None
    alternative_control: Optional[str] = None
    date_identified: Optional[date_type] = None
    target_fix_date: Optional[date_type] = None
    date_resolved: Optional[date_type] = None


class BulkTrackerCreate(BaseModel):
    entries: List[TrackerEntryCreate]


class BulkDeleteRequest(BaseModel):
    ids: List[str]


class PaginatedTrackerEntries(BaseModel):
    items: List[TrackerEntryOut]
    total: int
    page: int
    page_size: int
    pages: int


class TrackerStats(BaseModel):
    total: int
    status_counts: dict
    tenant_counts: dict
    risk_register_count: int



class FromVulnerabilitiesRequest(BaseModel):
    vulnerability_ids: List[str]
    tracker_tenant_id: Optional[str] = None


# ── Helper ────────────────────────────────────────────────────────────────────

def _entry_to_out(entry: TrackerEntry) -> TrackerEntryOut:
    return TrackerEntryOut(
        id=entry.id,
        tracker_tenant_id=entry.tracker_tenant_id,
        tracker_tenant_name=entry.tracker_tenant.name if entry.tracker_tenant else None,
        plugin_id=entry.plugin_id,
        plugin_name=entry.plugin_name,
        solution=entry.solution,
        count=entry.count,
        assigned_to=entry.assigned_to,
        assigned_user_id=entry.assigned_user_id,
        engineer_comment=entry.engineer_comment,
        status=entry.status,
        blocker_comment=entry.blocker_comment,
        risk_register=entry.risk_register,
        alternative_control=entry.alternative_control,
        date_identified=entry.date_identified.isoformat() if entry.date_identified else None,
        target_fix_date=entry.target_fix_date.isoformat() if entry.target_fix_date else None,
        date_resolved=entry.date_resolved.isoformat() if entry.date_resolved else None,
        created_at=entry.created_at.isoformat(),
        updated_at=entry.updated_at.isoformat(),
    )


def _require_admin(user: User):
    """Kept for call-site compatibility; delegates to app.services.authz."""
    require_admin(user)


def _label_or_404(db: Session, tenant_id: str, label_id: Optional[str]) -> Optional[str]:
    """A tracker label must belong to the caller's tenant (P0 S03a)."""
    if not label_id:
        return None
    ok = db.query(TrackerTenant.id).filter(
        TrackerTenant.id == label_id, TrackerTenant.tenant_id == tenant_id
    ).first()
    if not ok:
        raise HTTPException(404, "Tracker tenant label not found")
    return label_id


def _assignee_candidates(db: Session, tenant_id: str):
    q = db.query(User).filter(User.is_active == True)  # noqa: E712
    if get_settings().is_single_tenant:
        return q.filter((User.tenant_id == tenant_id) | (User.tenant_id.is_(None)))
    return q.filter(User.tenant_id == tenant_id)


def _resolve_assignee(db: Session, tenant_id: str, assigned_user_id: Optional[str],
                      assigned_to: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """Return (assigned_user_id, assigned_to text).

    An explicit assigned_user_id must be a user of this tenant. Otherwise the
    free-text assigned_to is matched to exactly one user (name or email).
    """
    text = _sanitize_str(assigned_to, 255) if assigned_to is not None else None
    if assigned_user_id:
        user = _assignee_candidates(db, tenant_id).filter(User.id == assigned_user_id).first()
        if not user:
            raise HTTPException(422, "Assigned user not found in this tenant")
        return user.id, (text or user.full_name or user.email)
    if text:
        needle = text.strip().lower()
        matches = _assignee_candidates(db, tenant_id).filter(
            (func.lower(func.btrim(User.full_name)) == needle) | (func.lower(User.email) == needle)
        ).limit(2).all()
        return (matches[0].id if len(matches) == 1 else None), text
    return None, text


def _vm_ctx(db: Session, tenant_id: str, user: User):
    """VM estate scope for a non-admin in a VM-enabled organisation, else None."""
    if is_admin(user):
        return None
    from app.models.tenant import Tenant
    t = db.get(Tenant, tenant_id)
    if t is None or not (t.features or {}).get("vm"):
        return None
    from app.services.vm.scope import build_ctx
    return build_ctx(db, user, tenant_id)


def _visible_entries(db: Session, tenant_id: str, user: User):
    """Tracker entries the user may read (P0 S03c, owner decision 2).

    Vulnerability Manager rows (estate_id set) also honour the user's estate
    grants, exactly as /api/vm/tracker does.
    """
    q = db.query(TrackerEntry).filter(TrackerEntry.tenant_id == tenant_id)
    ctx = _vm_ctx(db, tenant_id, user)
    if ctx is not None:
        q = q.filter(TrackerEntry.estate_id.is_(None) | TrackerEntry.estate_id.in_([e.id for e in ctx.estates]))
    if not has_permission(user, TRACKER_READ_ALL):
        q = q.filter(TrackerEntry.assigned_user_id == user.id)
    return q



# ══════════════════════════════════════════════════════════════════════════════
# TRACKER TENANTS (labels)
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/tenants", response_model=List[TrackerTenantOut])
def list_tracker_tenants(
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    tenants = (
        db.query(TrackerTenant)
        .filter(TrackerTenant.tenant_id == tenant_id)
        .order_by(TrackerTenant.name.asc())
        .all()
    )
    return [
        TrackerTenantOut(id=t.id, name=t.name, created_at=t.created_at.isoformat())
        for t in tenants
    ]


@router.post("/tenants", response_model=TrackerTenantOut, status_code=201)
def create_tracker_tenant(
    body: TrackerTenantCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    _require_admin(current_user)
    name = body.name.strip()
    if not name:
        raise HTTPException(422, "Name is required")
    if len(name) > 120:
        raise HTTPException(422, "Name too long (max 120 chars)")

    existing = db.query(TrackerTenant).filter(
        TrackerTenant.tenant_id == tenant_id,
        func.lower(TrackerTenant.name) == name.lower(),
    ).first()
    if existing:
        raise HTTPException(409, f"Tracker tenant '{name}' already exists")

    t = TrackerTenant(tenant_id=tenant_id, name=name)
    db.add(t)
    db.commit()
    db.refresh(t)
    return TrackerTenantOut(id=t.id, name=t.name, created_at=t.created_at.isoformat())


@router.patch("/tenants/{tt_id}", response_model=TrackerTenantOut)
def update_tracker_tenant(
    tt_id: str,
    body: TrackerTenantUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    _require_admin(current_user)
    t = db.query(TrackerTenant).filter(
        TrackerTenant.id == tt_id,
        TrackerTenant.tenant_id == tenant_id,
    ).first()
    if not t:
        raise HTTPException(404, "Tracker tenant not found")
    name = body.name.strip()
    if not name:
        raise HTTPException(422, "Name is required")
    t.name = name
    db.commit()
    db.refresh(t)
    return TrackerTenantOut(id=t.id, name=t.name, created_at=t.created_at.isoformat())


@router.delete("/tenants/{tt_id}", status_code=204)
def delete_tracker_tenant(
    tt_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    _require_admin(current_user)
    t = db.query(TrackerTenant).filter(
        TrackerTenant.id == tt_id,
        TrackerTenant.tenant_id == tenant_id,
    ).first()
    if not t:
        raise HTTPException(404, "Tracker tenant not found")
    # Null out references in tracker entries, don't cascade delete entries
    db.query(TrackerEntry).filter(TrackerEntry.tracker_tenant_id == tt_id).update(
        {"tracker_tenant_id": None}, synchronize_session=False
    )
    db.delete(t)
    db.commit()


# ══════════════════════════════════════════════════════════════════════════════
# TRACKER ENTRIES
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/stats", response_model=TrackerStats)
def get_tracker_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    base = _visible_entries(db, tenant_id, current_user)
    total = base.count()

    # Status counts
    status_rows = (
        base.with_entities(TrackerEntry.status, func.count(TrackerEntry.id))
        .group_by(TrackerEntry.status)
        .all()
    )
    status_counts = {row[0]: row[1] for row in status_rows}

    # Tenant counts
    tenant_rows = (
        base.join(TrackerTenant, TrackerEntry.tracker_tenant_id == TrackerTenant.id, isouter=True)
        .with_entities(TrackerTenant.name, func.count(TrackerEntry.id))
        .group_by(TrackerTenant.name)
        .all()
    )
    tenant_counts = {(row[0] or "Unassigned"): row[1] for row in tenant_rows}

    risk_register_count = base.filter(TrackerEntry.risk_register == True).count()

    return TrackerStats(
        total=total,
        status_counts=status_counts,
        tenant_counts=tenant_counts,
        risk_register_count=risk_register_count,
    )


@router.get("", response_model=PaginatedTrackerEntries)
def list_tracker_entries(
    tracker_tenant_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    risk_register: Optional[bool] = Query(None),
    assigned_to: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    query = _visible_entries(db, tenant_id, current_user)

    if tracker_tenant_id:
        query = query.filter(TrackerEntry.tracker_tenant_id == tracker_tenant_id)
    if status:
        query = query.filter(TrackerEntry.status == status)
    if risk_register is not None:
        query = query.filter(TrackerEntry.risk_register == risk_register)
    if assigned_to:
        query = query.filter(TrackerEntry.assigned_to.ilike(f"%{assigned_to}%"))
    if search:
        term = f"%{search}%"
        query = query.filter(
            TrackerEntry.plugin_name.ilike(term) |
            TrackerEntry.plugin_id.ilike(term) |
            TrackerEntry.solution.ilike(term)
        )

    total = query.count()
    pages = max(1, (total + page_size - 1) // page_size)
    offset = (page - 1) * page_size
    entries = query.order_by(TrackerEntry.created_at.desc()).offset(offset).limit(page_size).all()

    return PaginatedTrackerEntries(
        items=[_entry_to_out(e) for e in entries],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.post("", response_model=TrackerEntryOut, status_code=201)
def create_tracker_entry(
    body: TrackerEntryCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    _require_admin(current_user)
    if not body.plugin_name or not body.plugin_name.strip():
        raise HTTPException(422, "Plugin name is required")
    if body.status and body.status not in VALID_STATUSES:
        raise HTTPException(422, f"Invalid status. Valid: {VALID_STATUSES}")

    label_id = _label_or_404(db, tenant_id, body.tracker_tenant_id)
    assignee_id, assignee_text = _resolve_assignee(db, tenant_id, body.assigned_user_id, body.assigned_to)
    entry = TrackerEntry(
        tenant_id=tenant_id,
        tracker_tenant_id=label_id,
        plugin_id=_sanitize_plugin_id(body.plugin_id),
        plugin_name=_sanitize_str(body.plugin_name, 512),
        solution=_sanitize_str(body.solution),
        count=max(0, min(body.count or 0, 999999)),
        assigned_to=assignee_text,
        assigned_user_id=assignee_id,
        engineer_comment=_sanitize_str(body.engineer_comment),
        status=body.status or "Open",
        blocker_comment=_sanitize_str(body.blocker_comment),
        risk_register=body.risk_register or False,
        alternative_control=_sanitize_str(body.alternative_control),
        date_identified=body.date_identified,
        target_fix_date=body.target_fix_date,
        date_resolved=body.date_resolved,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return _entry_to_out(entry)


@router.post("/bulk", status_code=201)
def bulk_create_tracker_entries(
    body: BulkTrackerCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    _require_admin(current_user)
    if not body.entries:
        raise HTTPException(422, "No entries provided")
    if len(body.entries) > 500:
        raise HTTPException(422, "Maximum 500 entries per batch")

    # Validate every label before writing anything (all-or-nothing).
    for item in body.entries:
        _label_or_404(db, tenant_id, item.tracker_tenant_id)

    created = 0
    for item in body.entries:
        name = _sanitize_str(item.plugin_name, 512)
        if not name:
            continue
        assignee_id, assignee_text = _resolve_assignee(db, tenant_id, item.assigned_user_id, item.assigned_to)
        entry = TrackerEntry(
            tenant_id=tenant_id,
            tracker_tenant_id=item.tracker_tenant_id,
            plugin_id=_sanitize_plugin_id(item.plugin_id),
            plugin_name=name,
            solution=_sanitize_str(item.solution),
            count=max(0, min(item.count or 0, 999999)),
            assigned_to=assignee_text,
            assigned_user_id=assignee_id,
            engineer_comment=_sanitize_str(item.engineer_comment),
            status=item.status if item.status in VALID_STATUSES else "Open",
            blocker_comment=_sanitize_str(item.blocker_comment),
            risk_register=item.risk_register or False,
            alternative_control=_sanitize_str(item.alternative_control),
            date_identified=item.date_identified,
            target_fix_date=item.target_fix_date,
            date_resolved=item.date_resolved,
        )
        db.add(entry)
        created += 1

    db.commit()
    return {"created": created}


@router.post("/from-vulnerabilities", status_code=201)
def create_from_vulnerabilities(
    body: FromVulnerabilitiesRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """
    Bulk push vulnerabilities into tracker.
    - Groups selected findings by plugin_id
    - Counts occurrences (one finding = one asset)
    - If tracker entry already exists for (tenant_id, plugin_id, tracker_tenant_id):
        updates Latest Count + delta + trend
    - If new: creates entry with Initial Count = Latest Count = group count
    """
    _require_admin(current_user)

    if not body.vulnerability_ids:
        raise HTTPException(422, "No vulnerability IDs provided")
    if len(body.vulnerability_ids) > 5000:
        raise HTTPException(422, "Maximum 5000 vulnerabilities per batch")

    # Validate tracker_tenant_id if provided
    if body.tracker_tenant_id:
        tt = db.query(TrackerTenant).filter(
            TrackerTenant.id == body.tracker_tenant_id,
            TrackerTenant.tenant_id == tenant_id,
        ).first()
        if not tt:
            raise HTTPException(404, "Tracker tenant label not found")

    # Fetch all findings, scoped to tenant
    findings = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.id.in_(body.vulnerability_ids),
        VulnerabilityFinding.tenant_id == tenant_id,
        VulnerabilityFinding.deleted_at.is_(None),
    ).all()

    if not findings:
        raise HTTPException(404, "No matching vulnerabilities found")

    # Group by plugin_id
    from collections import defaultdict
    groups = defaultdict(lambda: {"name": "", "solution": "", "count": 0})
    for f in findings:
        pid = (f.plugin_id or "").strip()
        if not pid or not pid.isdigit():
            continue
        groups[pid]["count"] += 1
        if not groups[pid]["name"]:
            groups[pid]["name"] = f.plugin_name or ""
            groups[pid]["solution"] = f.solution or ""

    created = 0
    updated = 0

    for pid, data in groups.items():
        # Dedup check — find existing entry with same plugin_id + tracker_tenant_id
        existing_query = db.query(TrackerEntry).filter(
            TrackerEntry.tenant_id == tenant_id,
            TrackerEntry.plugin_id == pid,
        )
        if body.tracker_tenant_id:
            existing_query = existing_query.filter(TrackerEntry.tracker_tenant_id == body.tracker_tenant_id)
        else:
            existing_query = existing_query.filter(TrackerEntry.tracker_tenant_id.is_(None))

        existing = existing_query.first()

        if existing:
            # Update Latest Count — preserves Initial Count and all manual fields
            # We're not storing delta/trend in DB (those are spreadsheet-only)
            # but we update count to reflect latest scan
            existing.count = data["count"]
            updated += 1
        else:
            # New entry
            entry = TrackerEntry(
                tenant_id=tenant_id,
                tracker_tenant_id=body.tracker_tenant_id,
                plugin_id=_sanitize_plugin_id(pid),
                plugin_name=_sanitize_str(data["name"], 512),
                solution=_sanitize_str(data["solution"]),
                count=data["count"],
                status="Open",
                risk_register=False,
            )
            db.add(entry)
            created += 1

    db.commit()
    return {
        "created": created,
        "updated": updated,
        "total_groups": len(groups),
        "skipped_invalid_plugin_ids": len(findings) - sum(g["count"] for g in groups.values()),
    }


@router.get("/{entry_id}", response_model=TrackerEntryOut)
def get_tracker_entry(
    entry_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    entry = _visible_entries(db, tenant_id, current_user).filter(
        TrackerEntry.id == entry_id,
    ).first()
    if not entry:
        raise HTTPException(404, "Tracker entry not found")
    return _entry_to_out(entry)


@router.patch("/{entry_id}", response_model=TrackerEntryOut)
def update_tracker_entry(
    entry_id: str,
    body: TrackerEntryUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """
    Admin can update all fields.
    tenant_user can update engineer_comment, blocker_comment and status, only
    on entries assigned to them (or any visible entry with tracker.write_all).
    """
    entry = _visible_entries(db, tenant_id, current_user).filter(
        TrackerEntry.id == entry_id,
    ).first()
    if not entry:
        raise HTTPException(404, "Tracker entry not found")

    admin = is_admin(current_user)
    if not admin and entry.assigned_user_id != current_user.id \
            and not has_permission(current_user, TRACKER_WRITE_ALL):
        raise HTTPException(403, "You can only update tracker entries assigned to you")
    if entry.estate_id is not None:
        ctx = _vm_ctx(db, tenant_id, current_user)
        if ctx is not None:
            ctx.by_id(entry.estate_id, write=True)     # 403 for read-only estate access

    # Fields tenant_user is allowed to edit
    user_fields = {"engineer_comment", "blocker_comment", "status"}
    update_data = body.model_dump(exclude_unset=True)

    if not admin:
        # Strip any field tenant_user shouldn't touch
        update_data = {k: v for k, v in update_data.items() if k in user_fields}
        if not update_data:
            raise HTTPException(403, "No editable fields for your role")

    if "status" in update_data and update_data["status"] not in VALID_STATUSES:
        raise HTTPException(422, f"Invalid status. Valid: {VALID_STATUSES}")

    if "tracker_tenant_id" in update_data:
        update_data["tracker_tenant_id"] = _label_or_404(db, tenant_id, update_data["tracker_tenant_id"])

    if "assigned_user_id" in update_data or "assigned_to" in update_data:
        if update_data.get("assigned_user_id") is None and update_data.get("assigned_to") in (None, ""):
            update_data["assigned_user_id"], update_data["assigned_to"] = None, None
        else:
            update_data["assigned_user_id"], update_data["assigned_to"] = _resolve_assignee(
                db, tenant_id, update_data.get("assigned_user_id"), update_data.get("assigned_to"))

    # Sanitise string fields before applying
    str_fields = {"plugin_name", "solution", "engineer_comment",
                  "blocker_comment", "alternative_control"}
    for field, value in update_data.items():
        if field in str_fields and isinstance(value, str):
            value = _sanitize_str(value, 512 if field == "plugin_name" else 2000)
        if field == "plugin_id":
            value = _sanitize_plugin_id(value)
        if field == "count" and isinstance(value, int):
            value = max(0, min(value, 999999))
        setattr(entry, field, value)

    db.commit()
    db.refresh(entry)
    return _entry_to_out(entry)


@router.delete("/bulk", status_code=200)
def bulk_delete_tracker_entries(
    body: BulkDeleteRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    _require_admin(current_user)
    if not body.ids:
        raise HTTPException(422, "No IDs provided")
    deleted = db.query(TrackerEntry).filter(
        TrackerEntry.id.in_(body.ids),
        TrackerEntry.tenant_id == tenant_id,
    ).delete(synchronize_session=False)
    db.commit()
    return {"deleted": deleted}


@router.delete("/{entry_id}", status_code=200)
def delete_tracker_entry(
    entry_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    _require_admin(current_user)
    entry = db.query(TrackerEntry).filter(
        TrackerEntry.id == entry_id,
        TrackerEntry.tenant_id == tenant_id,
    ).first()
    if not entry:
        raise HTTPException(404, "Tracker entry not found")
    db.delete(entry)
    db.commit()
    return {"deleted": 1}
