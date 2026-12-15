"""
VulnOps — IP Allowlist Middleware

If ALLOWED_IPS is set in config (comma-separated), only those IPs can access
protected routes. All other IPs receive 403 Forbidden.

Excluded paths (always pass through regardless of IP):
  - /health
  - /docs, /openapi.json (OpenAPI — dev mode only; disable in production Nginx)
  - /setup/wizard (setup wizard must be reachable to initial installer)
"""
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.config import get_settings

settings = get_settings()

# Paths that bypass IP restriction
_EXCLUDED_PREFIXES = [
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/setup",
]


def _get_client_ip(request: Request) -> str:
    """P0 S17: trusted-proxy aware (app/services/security/client_ip.py)."""
    from app.services.security.client_ip import client_ip

    return client_ip(request)


class IPAllowlistMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        allowed_ips = settings.allowed_ips_list

        # If no allowlist configured → allow all
        if not allowed_ips:
            return await call_next(request)

        # Always allow excluded paths
        path = request.url.path
        if any(path.startswith(prefix) for prefix in _EXCLUDED_PREFIXES):
            return await call_next(request)

        client_ip = _get_client_ip(request)

        if client_ip not in allowed_ips:
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Access denied: your IP address is not on the allowlist.",
                    "ip": client_ip,
                },
            )

        return await call_next(request)
