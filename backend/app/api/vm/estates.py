"""Estates, access grants and Vulnerability Manager settings (P1)."""
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field

from app.config import get_settings
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_superadmin
from app.models.tenant import Tenant
from app.models.user import User
from app.models.vm import ClientEstate, UserEstateAccess
from app.services.authz import is_admin
from app.services.vm import analysis, subdivisions
from app.services.vm.scope import VmCtx, vm_context, vm_organisation_available

router = APIRouter(tags=["Vulnerability Manager"])


def estate_out(e: ClientEstate) -> dict:
    return {"id": e.id, "code": e.code, "name": e.name, "color": e.color, "sort_order": e.sort_order,
            "asset_owner_tags": e.asset_owner_tags, "filename_hints": e.filename_hints,
            "fingerprint_week": e.fingerprint_week}


@router.get("/organisations")
def vm_organisations(response: Response, db: Session = Depends(get_db),
                     actor: User = Depends(require_superadmin)):
    response.headers["Cache-Control"] = "no-store"
    selection_required = not get_settings().is_single_tenant and actor.tenant_id is None
    organisations = [
        {"id": tenant.id, "name": tenant.name}
        for tenant in db.query(Tenant).filter(Tenant.is_active.is_(True), Tenant.archived_at.is_(None)).order_by(Tenant.name)
        if vm_organisation_available(tenant)
    ] if selection_required else []
    return {"selection_required": selection_required, "organisations": organisations}


@router.get("/me")
def vm_me(ctx: VmCtx = Depends(vm_context)):
    return {"tenant": {"id": ctx.tenant.id, "name": ctx.tenant.name,
                       "demo_data": (ctx.tenant.features or {}).get("demo_data") is True}, "is_admin": ctx.admin,
            "branding": {"product": get_settings().PLATFORM_PRODUCT_NAME,
                         "workspace": ctx.settings.get("workspace_label") or f"{ctx.tenant.name} Vulnerability Manager",
                         "reports": ctx.settings.get("report_label") or ctx.tenant.name},
            "estates": [estate_out(e) | {"writable": e.id in ctx.writable,
                        "subdivisions": [d for d in subdivisions.configured(e).subdivisions if d.enabled]} for e in ctx.estates],
            "settings": {"exploitable_epss": analysis.exploitable_epss(ctx.settings),
                         "client_it_desktop_estates": ctx.settings.get("client_it_desktop_estates",
                                                                       []),
                         "remediation_label": ctx.settings.get("remediation_label") or "Remediation team"}}


class EstateIn(BaseModel):
    code: str = Field(min_length=1, max_length=16, pattern=r"^[A-Za-z0-9_-]+$")
    name: str = Field(min_length=1, max_length=120)
    color: str = Field("#64748b", pattern=r"^#[0-9a-fA-F]{6}$")
    sort_order: int = 0
    asset_owner_tags: List[str] = []
    filename_hints: List[str] = []


class EstatePatch(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    color: Optional[str] = Field(None, pattern=r"^#[0-9a-fA-F]{6}$")
    sort_order: Optional[int] = None
    asset_owner_tags: Optional[List[str]] = None
    filename_hints: Optional[List[str]] = None
    is_active: Optional[bool] = None


@router.post("/estates", status_code=201)
def create_estate(body: EstateIn, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    code = body.code.upper()
    if ctx.db.query(ClientEstate).filter(ClientEstate.tenant_id == ctx.tenant_id, ClientEstate.code == code).first():
        raise HTTPException(409, f"Estate {code} already exists")
    e = ClientEstate(tenant_id=ctx.tenant_id, code=code, name=body.name, color=body.color,
                     sort_order=body.sort_order, asset_owner_tags=body.asset_owner_tags,
                     filename_hints=[h.lower() for h in body.filename_hints])
    ctx.db.add(e)
    ctx.db.flush()
    ctx.log("estate", e.id, f"Created estate {code}")
    ctx.db.commit()
    return estate_out(e)


@router.patch("/estates/{estate_id}")
def update_estate(estate_id: str, body: EstatePatch, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    e = ctx.db.query(ClientEstate).filter(ClientEstate.id == estate_id,
                                          ClientEstate.tenant_id == ctx.tenant_id).first()
    if e is None:
        raise HTTPException(404, "Estate not found")
    data = body.model_dump(exclude_unset=True)
    if data.get("is_active") and e.archived_at is not None:
        raise HTTPException(409, "This estate was archived by a platform administrator; "
                                 "it can only be restored from Organisation management")
    if "filename_hints" in data:
        data["filename_hints"] = [h.lower() for h in data["filename_hints"]]
    for k, v in data.items():
        setattr(e, k, v)
    ctx.log("estate", e.id, f"Updated estate {e.code}", fields=sorted(data))
    ctx.db.commit()
    return estate_out(e)


class AccessIn(BaseModel):
    grants: List[dict]   # [{"estate_id": ..., "access": "read"|"write"}]; [] = all estates


@router.get("/access")
def list_access_users(ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    users = ctx.db.query(User).filter(User.tenant_id == ctx.tenant_id).order_by(User.email)
    return [{"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role} for user in users]


@router.get("/access/{user_id}")
def get_access(user_id: str, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    target = ctx.db.get(User, user_id)
    if target is None or target.tenant_id != ctx.tenant_id:
        raise HTTPException(404, "User not found")
    rows = ctx.db.query(UserEstateAccess).filter(UserEstateAccess.user_id == user_id,
                                                 UserEstateAccess.tenant_id == ctx.tenant_id).all()
    return {"user_id": user_id, "all_estates": not rows and bool(target.vm_all_estates),
            "grants": [{"estate_id": r.estate_id, "access": r.access} for r in rows]}


@router.put("/access/{user_id}")
def set_access(user_id: str, body: AccessIn, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    target = ctx.db.get(User, user_id)
    if target is None or target.tenant_id != ctx.tenant_id:
        raise HTTPException(404, "User not found")
    ids = {e.id for e in ctx.estates}
    for g in body.grants:
        if g.get("estate_id") not in ids or g.get("access") not in ("read", "write"):
            raise HTTPException(422, "Each grant needs a valid estate_id and access read|write")
    ctx.db.query(UserEstateAccess).filter(UserEstateAccess.user_id == user_id,
                                          UserEstateAccess.tenant_id == ctx.tenant_id).delete()
    for g in body.grants:
        ctx.db.add(UserEstateAccess(tenant_id=ctx.tenant_id, user_id=user_id, estate_id=g["estate_id"],
                                    access=g["access"]))
    target.vm_all_estates = not body.grants
    ctx.log("user", user_id, "Estate access changed", grants=body.grants)
    ctx.db.commit()
    return get_access(user_id, ctx)


class SettingsIn(BaseModel):
    exploitable_epss: Optional[float] = Field(None, gt=0, le=1)
    client_it_desktop_estates: Optional[List[str]] = Field(None, max_length=200)
    workspace_label: Optional[str] = Field(None, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$")
    report_label: Optional[str] = Field(None, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$")
    remediation_label: Optional[str] = Field(None, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$")


@router.put("/settings")
def update_settings(body: SettingsIn, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    if body.client_it_desktop_estates is not None and not set(body.client_it_desktop_estates) <= {e.code for e in ctx.estates}:
        raise HTTPException(422, "Choose estate codes from the organisation")
    features = dict(ctx.tenant.features or {})
    vs = dict(features.get("vm_settings") or {})
    vs.update({k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None})
    features["vm_settings"] = vs
    ctx.tenant.features = features
    ctx.log("settings", ctx.tenant_id, "Vulnerability Manager settings changed", **vs)
    ctx.db.commit()
    return vs
