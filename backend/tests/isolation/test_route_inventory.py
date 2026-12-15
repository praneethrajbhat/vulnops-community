"""Every API route must authenticate, except a short, justified allowlist."""
from fastapi.routing import APIRoute

from app.dependencies import get_current_user
from app.main import app

PUBLIC = {
    ("GET", "/health"): "liveness probe",
    ("POST", "/api/auth/login"): "credentials are the authentication",
    ("GET", "/api/auth/verify-session"): "honeypot (fake IIS 500)",
    ("GET", "/api/notes/images/{tenant_id}/{filename}"): "short-lived HMAC-signed URL (P0 S08)",
}


def _depends_on_current_user(dependant) -> bool:
    for d in dependant.dependencies:
        if d.call is get_current_user or _depends_on_current_user(d):
            return True
    return False


def _walk(routes, prefix="", inherited=False):
    """Yield (full_path, route, router_level_auth). FastAPI 0.16x nests
    included routers lazily (_IncludedRouter), so recurse through them."""
    for r in routes:
        if isinstance(r, APIRoute):
            yield prefix + r.path, r, inherited
        elif hasattr(r, "original_router"):
            ctx = r.include_context
            deps = getattr(ctx, "dependencies", None) or []
            auth = inherited or any(getattr(d, "dependency", None) is get_current_user for d in deps)
            yield from _walk(r.original_router.routes, prefix + (ctx.prefix or ""), auth)


def test_route_walk_sees_all_routes():
    assert len(list(_walk(app.routes))) > 80


def test_every_route_authenticates_or_is_explicitly_public():
    unauth = set()
    for path, r, router_auth in _walk(app.routes):
        if not router_auth and not _depends_on_current_user(r.dependant):
            for m in r.methods:
                unauth.add((m, path))
    assert unauth == set(PUBLIC), sorted(unauth ^ set(PUBLIC))
