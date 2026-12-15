"""
VulnOps — Authorization helpers (P0 batch 3).

One place for role and permission decisions, replacing scattered string
checks such as `"admin" in str(role).lower()`.

Roles (UserRole): SUPERADMIN, TENANT_ADMIN, TENANT_USER.
Permissions are explicit grants stored in users.permissions (JSON list).
Admins (SUPERADMIN, TENANT_ADMIN) implicitly hold every tracker permission
within their tenant; estate-level scoping is added in P1.
"""
from typing import Iterable

from fastapi import HTTPException

from app.config import get_settings
from app.models.user import User, UserRole

ADMIN_ROLES = frozenset({UserRole.SUPERADMIN, UserRole.TENANT_ADMIN})

# Grantable permissions. Anything else is rejected when assigning.
TRACKER_READ_ALL = "tracker.read_all"     # see every tracker entry in the tenant
TRACKER_WRITE_ALL = "tracker.write_all"   # update engineer fields on every entry
DEMO_READ_ONLY = "demo.read_only"
KNOWN_PERMISSIONS = frozenset({TRACKER_READ_ALL, TRACKER_WRITE_ALL, DEMO_READ_ONLY})

_DEMO_READ_POSTS = frozenset({"/api/vm/search", "/api/vm/exports/vulnerabilities", "/api/auth/logout"})
_DEMO_MANAGEMENT = ("/api/vm/connections", "/api/vm/access", "/api/vm/settings", "/api/vm/subdivisions")


def enforce_demo_viewer(db, user, method, path):
    mode = get_settings().APP_MODE
    viewer = DEMO_READ_ONLY in (user.permissions or [])
    if mode == "standard" and not viewer:
        return
    if mode == "demo" and _role(user) == UserRole.SUPERADMIN:
        return
    if mode != "demo" or not viewer:
        raise HTTPException(403, "Account is unavailable in this operating mode")
    from app.models.tenant import Tenant

    tenant = db.get(Tenant, user.tenant_id) if user.tenant_id else None
    if (_role(user) != UserRole.TENANT_USER or user.vm_all_estates or tenant is None
            or not ((tenant.features or {}).get("demo_data") is True)):
        raise HTTPException(403, "Invalid demo viewer account")
    if method == "POST" and path in _DEMO_READ_POSTS:
        return
    if method in ("GET", "HEAD"):
        if path == "/api/auth/me":
            return
        if path.startswith("/api/vm/") and not any(path == base or path.startswith(base + "/") for base in _DEMO_MANAGEMENT):
            return
    raise HTTPException(403, "Demo viewer access is read-only")



def _role(user: User) -> UserRole:
    role = user.role
    if isinstance(role, UserRole):
        return role
    return UserRole(str(role).lower())


def is_admin(user: User) -> bool:
    return _role(user) in ADMIN_ROLES


def is_superadmin(user: User) -> bool:
    return _role(user) == UserRole.SUPERADMIN


def require_admin(user: User, detail: str = "Admin access required") -> None:
    if not is_admin(user):
        raise HTTPException(status_code=403, detail=detail)


def user_permissions(user: User) -> frozenset:
    raw = getattr(user, "permissions", None) or []
    return frozenset(p for p in raw if p in KNOWN_PERMISSIONS)


def has_permission(user: User, permission: str) -> bool:
    if permission not in KNOWN_PERMISSIONS:
        return False
    if is_admin(user):
        return True
    return permission in user_permissions(user)


def validate_permissions(perms: Iterable[str]) -> list[str]:
    perms = list(dict.fromkeys(perms or []))
    unknown = [p for p in perms if p not in KNOWN_PERMISSIONS]
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown permissions: {unknown}")
    return perms
