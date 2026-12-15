"""Settings -> Organisation & Client Management (superadmins only).

  GET  /api/platform/organisations              organisations with their client estates
  POST /api/platform/organisations/preview      stage 1: impact counts, blockers, confirm text, token
  POST /api/platform/organisations/archive      reversible (also /restore)
  POST /api/platform/organisations/delete       stage 2: token + typed confirmation; backup first
  GET  /api/platform/organisations/audit        recent administration audit records
Every route requires a superadmin (checked here on the server, not only in the UI).
The prefix avoids "/admin": the production Nginx refuses any URL containing it (scanner rule).
"""
from typing import List, Optional
from ipaddress import ip_network

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, EmailStr, Field, SecretStr, ValidationError
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_superadmin
from app.models.admin_audit import AdminAuditLog
from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.models.vm import ClientEstate, UserEstateAccess, VmUpload
from app.services import org_admin
from app.services.auth_service import hash_password

router = APIRouter(prefix="/platform/organisations", tags=["Organisation administration"])


class EstateRef(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)


class SelectionIn(BaseModel):
    tenant_ids: List[str] = Field(default_factory=list, max_length=200)
    estates: List[EstateRef] = Field(default_factory=list, max_length=500)
    confirm_own_organisation: bool = False


class DeleteIn(SelectionIn):
    token: str = Field(min_length=1, max_length=200)
    confirm_text: str = Field(min_length=1, max_length=255)


def _sel(db: Session, body: SelectionIn) -> org_admin.Selection:
    return org_admin.resolve(db, body.tenant_ids, [e.model_dump() for e in body.estates])


@router.get("")
def list_organisations(db: Session = Depends(get_db), actor: User = Depends(require_superadmin)):
    users = dict(db.query(User.tenant_id, func.count(User.id)).group_by(User.tenant_id).all())
    members = dict(db.query(UserEstateAccess.estate_id, func.count(UserEstateAccess.id))
                   .group_by(UserEstateAccess.estate_id).all())
    uploads = dict(db.query(VmUpload.estate_id, func.count(VmUpload.id)).filter(VmUpload.is_current.is_(True))
                   .group_by(VmUpload.estate_id).all())
    estates: dict = {}
    for e in db.query(ClientEstate).order_by(ClientEstate.sort_order, ClientEstate.code):
        estates.setdefault(e.tenant_id, []).append({
            "id": e.id, "code": e.code, "name": e.name, "color": e.color, "is_active": e.is_active,
            "archived_at": e.archived_at, "uploads": uploads.get(e.id, 0), "memberships": members.get(e.id, 0)})
    return {"current_tenant_id": actor.tenant_id, "organisations": [
        {"id": t.id, "name": t.name, "slug": t.slug, "is_active": t.is_active, "archived_at": t.archived_at,
         "created_at": t.created_at, "users": users.get(t.id, 0), "vm": bool((t.features or {}).get("vm")),
         "is_current": t.id == actor.tenant_id, "estates": estates.get(t.id, [])}
        for t in db.query(Tenant).order_by(Tenant.name)]}


class OrganisationIn(BaseModel):
    name: str = Field(min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$")
    slug: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    admin_email: EmailStr
    initial_password: SecretStr
    admin_network: str = Field(min_length=1, max_length=64)


@router.post("", status_code=201)
async def create_organisation(request: Request, db: Session = Depends(get_db),
                              actor: User = Depends(require_superadmin)):
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 4096:
            raise HTTPException(413, "Organisation request is too large")
        raw.extend(chunk)
    try:
        body = OrganisationIn.model_validate_json(raw)
    except ValidationError:
        raise HTTPException(422, "Invalid organisation parameters") from None
    password = body.initial_password.get_secret_value()
    if not 16 <= len(password.encode()) <= 72 or password.isspace() or not body.name.strip():
        raise HTTPException(422, "Enter a name and a password of 16 to 72 UTF-8 bytes")
    try:
        network = ip_network(body.admin_network, strict=True)
        if not network.prefixlen:
            raise ValueError
    except ValueError:
        raise HTTPException(422, "Supply a bounded administrator IP or CIDR") from None
    tenant = Tenant(name=body.name.strip(), slug=body.slug, features={"vm": True})
    try:
        db.add(tenant)
        db.flush()
        db.add(User(email=str(body.admin_email).lower(), hashed_password=hash_password(password),
                    role=UserRole.TENANT_ADMIN, tenant_id=tenant.id, is_active=True, allowed_ips=str(network),
                    must_change_password=True, totp_required=True, vm_all_estates=False))
        org_admin.audit(db, actor, "create", "ok", {"tenant_ids": [tenant.id]})
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Organisation slug or administrator email already exists") from None
    return {"id": tenant.id, "slug": tenant.slug, "name": tenant.name}


@router.post("/preview")
def preview(body: SelectionIn, db: Session = Depends(get_db), actor: User = Depends(require_superadmin)):
    sel = _sel(db, body)
    counts = org_admin.count(db, sel)
    token, exp = org_admin.issue_token(actor.id, sel, counts)
    own = actor.tenant_id in sel.tenant_ids
    return {"targets": sel.targets(db), "counts": counts, "confirm_text": org_admin.confirm_phrase(sel),
            "includes_own_organisation": own,
            "blockers": org_admin.blockers(db, actor, sel, body.confirm_own_organisation),
            "token": token, "expires_at": exp,
            "warning": "Permanent deletion cannot be undone without restoring a backup."}


def _archive(body: SelectionIn, db: Session, actor: User, restore: bool):
    sel = _sel(db, body)
    targets = sel.targets(db)
    action = "restore" if restore else "archive"
    if not restore:
        why = org_admin.blockers(db, actor, sel, body.confirm_own_organisation, for_archive=True)
        if why:
            org_admin.audit(db, actor, action, "refused", targets, detail={"reasons": why})
            db.commit()
            raise HTTPException(409, " ".join(why))
    changed = org_admin.archive(db, actor, sel, restore)
    org_admin.audit(db, actor, action, "ok", targets, counts=changed)
    db.commit()
    return {"ok": True, "changed": changed}


@router.post("/archive")
def archive(body: SelectionIn, db: Session = Depends(get_db), actor: User = Depends(require_superadmin)):
    return _archive(body, db, actor, restore=False)


@router.post("/restore")
def restore(body: SelectionIn, db: Session = Depends(get_db), actor: User = Depends(require_superadmin)):
    return _archive(body, db, actor, restore=True)


@router.post("/delete")
def delete(body: DeleteIn, db: Session = Depends(get_db), actor: User = Depends(require_superadmin)):
    sel = _sel(db, body)
    targets = sel.targets(db)

    def refuse(code: int, reason: str, **detail):
        db.rollback()
        org_admin.audit(db, actor, "delete", "refused", targets, detail={"reason": reason, **detail})
        db.commit()
        raise HTTPException(code, reason)

    if body.confirm_text != org_admin.confirm_phrase(sel):
        refuse(400, "The confirmation text does not match. Nothing was deleted.")
    # Lock the selected rows, then re-check everything the preview showed.
    if sel.tenant_ids:
        db.query(Tenant).filter(Tenant.id.in_(sel.tenant_ids)).with_for_update().all()
    if sel.estate_ids:
        db.query(ClientEstate).filter(ClientEstate.id.in_(sel.estate_ids)).with_for_update().all()
    counts = org_admin.count(db, sel)
    bad = org_admin.check_token(body.token, actor.id, sel, counts)
    if bad:
        refuse(409, bad)
    why = org_admin.blockers(db, actor, sel, body.confirm_own_organisation)
    if why:
        refuse(409, " ".join(why), reasons=why)
    files = org_admin.collect_files(db, sel)
    try:
        backup = org_admin.create_verified_backup(db)
    except RuntimeError as e:
        db.rollback()
        org_admin.audit(db, actor, "delete", "failed", targets, counts=counts["tables"],
                        detail={"reason": "backup failed", "error": str(e)})
        db.commit()
        raise HTTPException(503, "A verified backup could not be created, so nothing was deleted.")
    try:
        deleted = org_admin.delete(db, sel)
        db.commit()
    except Exception as e:  # noqa: BLE001 - rolled back and recorded
        db.rollback()
        org_admin.audit(db, actor, "delete", "failed", targets, counts=counts["tables"],
                        detail={"reason": "database delete failed, rolled back", "error": type(e).__name__,
                                "backup": backup})
        db.commit()
        raise HTTPException(500, "The deletion failed and was rolled back. Nothing was deleted.")
    file_errors = org_admin.remove_files(files)
    org_admin.audit(db, actor, "delete", "ok" if not file_errors else "ok_file_errors", targets, counts=deleted,
                    detail={"backup": backup, "files_removed": len(files) - len(file_errors),
                            "file_errors": file_errors})
    db.commit()
    return {"ok": True, "deleted": deleted, "backup": {"path": backup["path"], "tables": backup["tables"]},
            "files_removed": len(files) - len(file_errors), "file_errors": file_errors}


@router.get("/audit")
def audit_log(limit: int = 50, db: Session = Depends(get_db), actor: User = Depends(require_superadmin)):
    rows = db.query(AdminAuditLog).order_by(AdminAuditLog.created_at.desc()).limit(max(1, min(limit, 200))).all()
    return [{"id": r.id, "at": r.created_at, "actor_email": r.actor_email, "action": r.action, "outcome": r.outcome,
             "targets": r.targets, "counts": r.counts,
             "detail": {k: v for k, v in (r.detail or {}).items() if k != "backup"}} for r in rows]
