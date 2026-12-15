# VulnOps — API Package
from fastapi import APIRouter
from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.api.uploads import router as uploads_router
from app.api.settings import router as settings_router
from app.api.vulnerabilities import router as vulnerabilities_router
from app.api.dashboard import router as dashboard_router
from app.api.system import router as system_router
from app.api.tracker import router as tracker_router
from app.api.notes_images import router as notes_images_router
from app.api.vm import router as vm_router
from app.api.admin_orgs import router as admin_orgs_router

api_router = APIRouter()
api_router.include_router(auth_router,            prefix="/auth",     tags=["Auth"])
api_router.include_router(users_router,           prefix="/users",    tags=["Users"])
api_router.include_router(uploads_router,         prefix="/uploads",  tags=["Uploads"])
api_router.include_router(settings_router,        prefix="/settings", tags=["Settings"])
api_router.include_router(vulnerabilities_router, tags=["Vulnerabilities"])
api_router.include_router(dashboard_router,        tags=["Dashboard"])
api_router.include_router(system_router,           tags=["System"])
api_router.include_router(tracker_router,      tags=["Tracker"])
api_router.include_router(notes_images_router)
api_router.include_router(vm_router)
api_router.include_router(admin_orgs_router)
