"""
VulnOps — FastAPI Entry Point
"""
import uuid
import logging
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.middleware.tenant import TenantContextMiddleware
from app.middleware.ip_allowlist import IPAllowlistMiddleware
from app.api import api_router

logger = logging.getLogger("vulnops")
settings = get_settings()

app = FastAPI(
    title="VulnOps Community Edition API",
    version="1.0.0",
    description="VulnOps Backend API",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# ── Global exception handler ─────────────────────────────────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    error_id = str(uuid.uuid4())
    logger.error("Unhandled exception [%s]: %s", error_id, type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"error": "An unexpected error occurred.", "error_id": error_id},
    )

# ── Middleware ────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(IPAllowlistMiddleware)
app.add_middleware(TenantContextMiddleware)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "private, no-store"
    return response


# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(api_router, prefix="/api")

# ── Note images ───────────────────────────────────────────────────────────────
# P0 S08: the unauthenticated StaticFiles mount was removed; images are served
# by app/api/notes_images.py only with a valid short-lived signature.

# ── Health check ──────────────────────────────────────────────────────────────
@app.get("/health", tags=["System"])
async def health_check():
    return {"status": "ok"}
