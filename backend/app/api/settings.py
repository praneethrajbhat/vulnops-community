"""
VulnOps — Settings API
Manages organisation settings and upload retention.
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.user import User, UserRole
from app.models.tenant import Tenant


router = APIRouter()


# ── Schemas ───────────────────────────────────────────────────────────────────

class TenantOut(BaseModel):
    id: str
    name: str
    slug: str
    contact_email: Optional[str]
    is_active: bool

    class Config:
        from_attributes = True


class UpdateTenantRequest(BaseModel):
    name: Optional[str] = None
    contact_email: Optional[str] = None


# ── Helpers ───────────────────────────────────────────────────────────────────

def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role not in (UserRole.SUPERADMIN, UserRole.TENANT_ADMIN):
        raise HTTPException(status_code=403, detail="Admin access required.")
    return current_user


def get_tenant_id(user: User) -> str:
    """P0 S04: same resolution as dependencies.get_effective_tenant_id.

    Previously a SUPERADMIN always got ONPREM_TENANT_ID, even in multi-tenant
    mode. Now: the user's own tenant; in single-tenant mode a tenant-less user
    gets ONPREM_TENANT_ID (unchanged on-prem behaviour); otherwise 403.
    """
    from app.dependencies import get_effective_tenant_id

    return get_effective_tenant_id(user)


# ── Tenant info endpoints ─────────────────────────────────────────────────────

@router.get("/tenant", response_model=TenantOut)
def get_tenant(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    tenant_id = get_tenant_id(current_user)
    tenant = db.get(Tenant, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    return tenant


@router.patch("/tenant", response_model=TenantOut)
def update_tenant(
    body: UpdateTenantRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    tenant_id = get_tenant_id(current_user)
    tenant = db.get(Tenant, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found.")

    if body.name is not None:
        tenant.name = body.name
    if body.contact_email is not None:
        tenant.contact_email = body.contact_email

    db.commit()
    db.refresh(tenant)
    return tenant


# ── Retention policy endpoints ────────────────────────────────────────────────

class RetentionOut(BaseModel):
    csv_retention_days: int


class RetentionPatch(BaseModel):
    csv_retention_days: int

    class Config:
        from_attributes = True


@router.get("/retention", response_model=RetentionOut)
def get_retention(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    tenant_id = get_tenant_id(current_user)
    tenant = db.get(Tenant, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    return RetentionOut(csv_retention_days=tenant.csv_retention_days)


@router.patch("/retention", response_model=RetentionOut)
def update_retention(
    body: RetentionPatch,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    if body.csv_retention_days < 1 or body.csv_retention_days > 3650:
        raise HTTPException(status_code=422, detail="Retention must be between 1 and 3650 days.")
    tenant_id = get_tenant_id(current_user)
    tenant = db.get(Tenant, tenant_id)
    if not tenant:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    tenant.csv_retention_days = body.csv_retention_days
    db.commit()
    return RetentionOut(csv_retention_days=tenant.csv_retention_days)


# ── Backup & Restore endpoints ────────────────────────────────────────────────
