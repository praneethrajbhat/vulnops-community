"""
VulnOps — Tenant Context Middleware

SaaS mode (TENANT_MODE=multi):
  - Reads tenant_id from the validated JWT token (set by auth dependency).
  - Stored in request.state.tenant_id.

On-prem mode (TENANT_MODE=single):
  - Always injects ONPREM_TENANT_ID regardless of token content.
  - Eliminates all tenant-routing logic on on-prem instances.

This middleware does NOT authenticate the user — that's done by the JWT
dependency in individual route handlers. It only sets tenant context.
"""
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.config import get_settings

settings = get_settings()


class TenantContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        if settings.is_single_tenant:
            # On-prem: always inject the fixed tenant ID
            request.state.tenant_id = settings.ONPREM_TENANT_ID
        else:
            # SaaS: tenant_id will be set later by the JWT auth dependency.
            # Default to None; routes requiring a tenant will fail if not set.
            request.state.tenant_id = getattr(request.state, "tenant_id", None)

        response = await call_next(request)
        return response
