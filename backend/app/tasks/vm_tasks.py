"""Celery tasks for the Vulnerability Manager (parsing uploaded batches)."""
import logging

from app.celery_app import celery
from app.database import SessionLocal
from app.models.vm import ClientEstate, VmUploadBatch

logger = logging.getLogger(__name__)


@celery.task(name="vm.parse_batch")
def parse_batch(batch_id: str):
    from app.services.vm import ingest

    db = SessionLocal()
    try:
        batch = db.get(VmUploadBatch, batch_id)
        if batch is None:
            return {"status": "missing"}
        estates = (db.query(ClientEstate).filter(ClientEstate.tenant_id == batch.tenant_id,
                                                 ClientEstate.is_active.is_(True))
                   .order_by(ClientEstate.sort_order).all())
        try:
            if batch.kind == "weekly":
                ingest.preview_weekly_batch(db, batch, estates)
            else:
                ingest.preview_scan_health_batch(db, batch, estates)
        except Exception:
            logger.exception("vm batch %s failed", batch_id)
            batch.status = "error"
        db.commit()
        return {"status": batch.status}
    finally:
        db.close()


@celery.task(name="vm.save_batch")
def save_batch_task(batch_id: str):
    """Save a reviewed batch in one transaction; record the outcome on the batch."""
    from app.models.user import User
    from app.services.security.errors import logged_error
    from app.services.vm import ingest
    from app.services.vm.saving import save_batch
    from app.services.vm.scope import build_ctx

    db = SessionLocal()
    try:
        batch = db.get(VmUploadBatch, batch_id)
        if batch is None or batch.status != "saving":
            return {"status": "skipped"}
        user = db.get(User, batch.committed_by) if batch.committed_by else None
        try:
            if user is None or not user.is_active:
                raise ValueError("The user who saved this batch is no longer active.")
            ctx = build_ctx(db, user, batch.tenant_id)
            saved = save_batch(ctx, batch)
            batch.status, batch.result = "saved", {"saved": saved}
            db.commit()
            ingest.discard_batch_files(batch.id)
            _refresh_after_save(db, ctx)
        except Exception as e:  # noqa: BLE001
            db.rollback()
            batch = db.get(VmUploadBatch, batch_id)
            msg = str(e) if isinstance(e, ValueError) else logged_error("Saving the upload failed", e)
            batch.status, batch.result = "save_error", {"error": msg}
            db.commit()
        return {"status": batch.status}
    finally:
        db.close()


def _refresh_after_save(db, ctx):
    """Rebuild stored history figures straight after a save (already in the background)."""
    from app.services.vm import derived

    for e in ctx.estates:
        try:
            derived.refresh(db, ctx.tenant_id, e, ctx.settings)
        except Exception:  # noqa: BLE001 - the save itself succeeded; readers fall back to live figures
            db.rollback()
            logger.exception("vm metrics refresh after save failed for estate %s", e.id)


@celery.task(name="vm.refresh_derived")
def refresh_derived(tenant_id: str, estate_id: str):
    """Rebuild one estate's stored trend points and fix events if their inputs changed."""
    from app.models.tenant import Tenant
    from app.services.vm import derived

    db = SessionLocal()
    try:
        estate = db.get(ClientEstate, estate_id)
        tenant = db.get(Tenant, tenant_id)
        if estate is None or tenant is None or estate.tenant_id != tenant_id:
            return {"status": "missing"}
        settings = dict((tenant.features or {}).get("vm_settings") or {})
        return {"status": "rebuilt" if derived.refresh(db, tenant_id, estate, settings) else "fresh"}
    finally:
        db.close()


@celery.task(name="vm.cleanup_stale_batches")
def cleanup_stale_batches(max_age_hours: int = 24):
    """Delete staged upload files of batches never saved (client data must not
    linger on disk). Database rows stay as an audit trail, marked expired."""
    from datetime import datetime, timedelta, timezone

    from app.services.vm import ingest

    db = SessionLocal()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        stale = db.query(VmUploadBatch).filter(
            VmUploadBatch.updated_at < cutoff,
            VmUploadBatch.status.in_(["receiving", "parsing", "preview", "error", "save_error", "cancelled"])).all()
        for b in stale:
            ingest.discard_batch_files(b.id)
            b.status = "expired"
        db.commit()
        return {"expired": len(stale)}
    finally:
        db.close()
