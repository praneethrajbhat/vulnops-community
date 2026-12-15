"""Vulnerability Manager API (/api/vm). Every route depends on vm_context,
which requires an authenticated user, the tenant's 'vm' feature flag and
applies estate scoping."""
from fastapi import APIRouter

from app.api.vm import asset_metadata, collab, connections, estates, exports, findings, scanhealth_inventory, subdivisions, uploads, workflow, worklist

router = APIRouter(prefix="/vm")
router.include_router(estates.router)
router.include_router(uploads.router)
router.include_router(findings.router)
router.include_router(workflow.router)
router.include_router(scanhealth_inventory.router)
router.include_router(exports.router)
router.include_router(collab.router)
router.include_router(worklist.router)
router.include_router(connections.router)
router.include_router(asset_metadata.router)
router.include_router(subdivisions.router)
