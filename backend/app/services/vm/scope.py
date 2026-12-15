"""
Request context for the Vulnerability Manager: tenant feature flag, estate
scope and write permission (P1). Isolation rules:
  - tenant comes from the authenticated account or explicit platform-superadmin context
  - visible estates = all active estates of the tenant for admins and for
    users flagged vm_all_estates with no grants; otherwise only granted estates
    (none when every granted estate has been deleted)
  - an estate filter from the request is intersected with the visible set
  - anything outside scope is 404
"""
from dataclasses import dataclass, field
from typing import Optional
from uuid import UUID

from fastapi import Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.dependencies import get_current_user, get_effective_tenant_id
from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.models.vm import ChangeLog, ClientEstate, UserEstateAccess
from app.services.authz import DEMO_READ_ONLY, is_admin


SUBDIVISION_READS = {
    "/summary", "/matrix", "/search", "/search/quick-counts", "/trend", "/trend/week", "/fixed", "/compare",
    "/top-fixes", "/worklist", "/worklist/export", "/exports/vulnerabilities", "/exports/critical-high-by-age",
    "/exports/asset-lists", "/exports/progress-review", "/exports/history.csv", "/exports/remediation-plan",
    "/exports/deck", "/exports/matrix.xlsx", "/exports/week-in-review.xlsx",
}


@dataclass
class VmCtx:
    db: Session
    user: User
    tenant: Tenant
    tenant_id: str
    estates: list                              # visible, sort order
    writable: set = field(default_factory=set)
    tenant_estates: list = field(default_factory=list)   # every active estate of the tenant
    dirty: bool = False                        # a logged change: stored metrics may need a rebuild
    rules_raw: bool = False                    # global Rules filter: Raw (as Tenable); reads only, never scope

    subdivision_name: str | None = None
    subdivision_assets: set | None = None

    def report_name(self, estate):
        return f"{estate.name} · {self.subdivision_name}" if self.subdivision_name else estate.name

    @property
    def admin(self) -> bool:
        return is_admin(self.user)

    @property
    def sees_all_estates(self) -> bool:
        """True when the caller's scope covers every active estate (organisation-wide reader)."""
        return {e.id for e in self.estates} >= {e.id for e in self.tenant_estates}

    @property
    def org_wide_writer(self) -> bool:
        """Admins, or users whose write scope covers every active estate."""
        return self.admin or self.writable >= {e.id for e in self.tenant_estates}

    @property
    def settings(self) -> dict:
        return dict((self.tenant.features or {}).get("vm_settings") or {})

    def by_id(self, estate_id: str, write: bool = False) -> ClientEstate:
        e = next((e for e in self.estates if e.id == estate_id), None)
        if e is None:
            raise HTTPException(404, "Estate not found")
        if write and e.id not in self.writable:
            raise HTTPException(403, "You have read-only access to this estate")
        return e

    def select(self, codes: Optional[str]) -> list:
        """Estates named in ?estates=CLOUD,OPS (or ids), intersected with scope."""
        if not codes:
            return list(self.estates)
        wanted = {c.strip().upper() for c in codes.split(",") if c.strip()}
        return [e for e in self.estates if e.code.upper() in wanted or e.id.upper() in wanted]

    def require_admin(self):
        if not self.admin:
            raise HTTPException(403, "Admin access required")

    def log(self, entity_type: str, entity_id: str, action: str, **detail):
        self.dirty = True
        self.db.add(ChangeLog(tenant_id=self.tenant_id, entity_type=entity_type, entity_id=str(entity_id),
                              actor_id=self.user.id, action=action[:255], detail=detail))


def vm_organisation_available(tenant: Tenant) -> bool:
    return tenant.is_active and tenant.archived_at is None and bool((tenant.features or {}).get("vm"))


def vm_tenant_id(request: Request, user: User = Depends(get_current_user)) -> str:
    requested = request.headers.get("X-VM-Organisation")
    if get_settings().is_single_tenant or user.tenant_id or user.role != UserRole.SUPERADMIN:
        tenant_id = get_effective_tenant_id(user)
        if requested is not None and requested != tenant_id:
            raise HTTPException(403, "Organisation context is not authorised")
        return tenant_id
    if requested is None:
        raise HTTPException(403, "Select an organisation to continue")
    try:
        return str(UUID(requested))
    except ValueError:
        raise HTTPException(404, "Organisation is unavailable") from None


def vm_context(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    tenant_id: str = Depends(vm_tenant_id),
):
    response.headers["Cache-Control"] = "no-store"
    ctx = build_ctx(db, user, tenant_id)
    # Rules: Applied | Raw (as Tenable). Changes calculations only; estate scope is
    # already fixed above, so Raw can never widen what the user may see.
    mode = (request.headers.get("x-vm-rules") or request.query_params.get("rules") or "").lower()
    ctx.rules_raw = mode == "raw"
    subdivision = request.query_params.get("subdivision")
    if subdivision:
        path = request.url.path.removeprefix("/api/vm")
        if path not in SUBDIVISION_READS and not path.startswith(("/findings/", "/assets/")):
            raise HTTPException(422, "This operation uses the parent estate")
        from app.services.vm import subdivisions

        try:
            estate_id, division_id = (str(UUID(value)) for value in subdivision.split(":"))
        except ValueError:
            raise HTTPException(404, "Reporting subdivision not found") from None
        estate = ctx.by_id(estate_id)
        config = subdivisions.configured(estate)
        division = next((d for d in config.subdivisions if str(d.id) == division_id and d.enabled), None)
        if division is None:
            raise HTTPException(404, "Reporting subdivision not found")
        if not any(r.subdivision == division.id for r in config.rules):
            raise HTTPException(409, "This reporting subdivision has no configured asset mapping")
        ctx.estates = [estate]
        ctx.subdivision_name = division.name
        ctx.subdivision_assets = set()
        query = subdivisions.bounded_assets(ctx, estate)
        classify = subdivisions.classifier(ctx, estate, config)
        for asset in query.yield_per(500):
            if classify(asset)[1] == division.id:
                ctx.subdivision_assets.add(asset.id)
        if not ctx.subdivision_assets:
            raise HTTPException(409, "This subdivision has no assets matched by its configured rules")
    yield ctx
    if ctx.dirty:
        # After a change (risk acceptance, exclusion, tracker status, upload...),
        # queue a rebuild of the stored history figures whose inputs changed.
        import logging

        from app.services.vm import derived
        try:
            derived.request_refresh(db, tenant_id, list(ctx.estates), settings=ctx.settings)
        except Exception:  # noqa: BLE001 - never fail the user's request over a background refresh
            db.rollback()
            logging.getLogger(__name__).exception("queueing VM metrics refresh failed")


def build_ctx(db: Session, user: User, tenant_id: str) -> VmCtx:
    """Shared by the API dependency and Celery tasks (same scope rules)."""
    tenant = db.get(Tenant, tenant_id)
    if tenant is None or not vm_organisation_available(tenant):
        raise HTTPException(404, "Vulnerability Manager is not enabled for this organisation")
    estates = (db.query(ClientEstate)
               .filter(ClientEstate.tenant_id == tenant_id, ClientEstate.is_active.is_(True))
               .order_by(ClientEstate.sort_order, ClientEstate.code).all())
    if is_admin(user):
        return VmCtx(db, user, tenant, tenant_id, estates, {e.id for e in estates}, estates)
    grants = db.query(UserEstateAccess).filter(UserEstateAccess.user_id == user.id,
                                               UserEstateAccess.tenant_id == tenant_id).all()
    if not grants:
        # "All estates" is an explicit per-user state (users.vm_all_estates), not the mere
        # absence of grant rows: deleting a user's last granted estate must not widen access.
        if getattr(user, "vm_all_estates", True):
            return VmCtx(db, user, tenant, tenant_id, estates, {e.id for e in estates}, estates)
        return VmCtx(db, user, tenant, tenant_id, [], set(), estates)
    by_id = {g.estate_id: g.access for g in grants}
    visible = [e for e in estates if e.id in by_id]
    writable = set() if DEMO_READ_ONLY in (user.permissions or []) else {e.id for e in visible if by_id[e.id] == "write"}
    return VmCtx(db, user, tenant, tenant_id, visible, writable, estates)


def estates_param(estates: Optional[str] = Query(None, description="Comma-separated estate codes")):
    return estates
