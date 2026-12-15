"""

Two scheduled tasks:
  1. purge_expired_csv_files       — runs daily 03:00 UTC
     Removes CSV files from disk for uploads older than tenant.csv_retention_days.
     Sets file_purged_at. Findings + scripts untouched.

  2. hard_delete_expired_soft_deletes — runs daily 03:30 UTC
     For uploads soft-deleted >14 days ago, hard-deletes upload + its
     soft-deleted findings + scripts.

Register in celery_app.py 'include' list AND in beat_schedule.
"""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from celery.utils.log import get_task_logger
from sqlalchemy import and_, delete

from app.celery_app import celery
from app.database import SessionLocal
from app.models.script import GeneratedScript
from app.models.tenant import Tenant
from app.models.upload import ScanUpload
from app.models.vulnerability import VulnerabilityFinding

logger = get_task_logger(__name__)

from app.config import get_settings as _get_settings

UPLOAD_DIR = Path(_get_settings().UPLOAD_DIR)
HARD_DELETE_GRACE_DAYS = 14


def _upload_files(upload: ScanUpload) -> list[Path]:
    """On-disk files that may belong to an upload, confined to UPLOAD_DIR.

    Legacy layout (pre-May 2026 pipeline): UPLOAD_DIR/<upload_id>__<original_filename>.
    Also honours storage_path if set. Anything resolving outside UPLOAD_DIR
    is ignored (P0 S19).
    """
    base = UPLOAD_DIR.resolve()
    candidates = []
    if upload.original_filename:
        candidates.append(UPLOAD_DIR / f"{upload.id}__{upload.original_filename}")
    if upload.storage_path:
        candidates.append(UPLOAD_DIR / upload.storage_path)
    out = []
    for c in candidates:
        try:
            r = c.resolve()
        except OSError:
            continue
        if base in r.parents and r.is_file():
            out.append(r)
    return out


def _remove_files(upload: ScanUpload) -> bool:
    ok = True
    for f in _upload_files(upload):
        try:
            f.unlink()
        except OSError as e:
            logger.warning("Failed to remove CSV for upload %s: %s", upload.id, type(e).__name__)
            ok = False
    return ok


@celery.task(name="retention.purge_expired_csv_files")
def purge_expired_csv_files():
    """Per-tenant: purge CSV files older than tenant.csv_retention_days.

    P0 S19: previously crashed on a nonexistent attribute (upload.filename) and
    never removed anything. Now also removes files still on disk for uploads
    that are already marked purged or soft-deleted. Database rows (uploads,
    findings, scripts) are never deleted here.
    """
    db = SessionLocal()
    purged = 0
    leftover_removed = 0
    try:
        now = datetime.now(timezone.utc)
        tenants = db.query(Tenant).filter(Tenant.is_active.is_(True)).all()
        for tenant in tenants:
            cutoff = now - timedelta(days=tenant.csv_retention_days)
            stale = (
                db.query(ScanUpload)
                .filter(
                    ScanUpload.tenant_id == tenant.id,
                    ScanUpload.created_at < cutoff,
                    ScanUpload.file_purged_at.is_(None),
                    ScanUpload.deleted_at.is_(None),
                )
                .all()
            )
            for upload in stale:
                if not _remove_files(upload):
                    continue
                upload.file_purged_at = now
                purged += 1
                logger.info("Purged CSV: tenant=%s upload=%s", tenant.slug, upload.id)
            leftovers = (
                db.query(ScanUpload)
                .filter(
                    ScanUpload.tenant_id == tenant.id,
                    (ScanUpload.file_purged_at.isnot(None)) | (ScanUpload.deleted_at.isnot(None)),
                )
                .all()
            )
            for upload in leftovers:
                if _upload_files(upload) and _remove_files(upload):
                    leftover_removed += 1
                    logger.info("Removed leftover CSV: tenant=%s upload=%s", tenant.slug, upload.id)
            db.commit()
        return {"purged": purged, "leftover_files_removed": leftover_removed}
    finally:
        db.close()


@celery.task(name="retention.hard_delete_expired_soft_deletes")
def hard_delete_expired_soft_deletes():
    """Hard-delete soft-deleted uploads older than HARD_DELETE_GRACE_DAYS.

    P0 S19: scan_uploads -> vulnerability_findings is ON DELETE CASCADE (verified
    on production), and the ORM relationship is delete-orphan, so deleting an
    upload used to delete its LIVE findings too. Now:
      - only soft-deleted findings (and their scripts) are deleted, explicitly;
      - an upload that still owns any live finding is kept and reported.
    """
    db = SessionLocal()
    hard_deleted = 0
    kept_live = 0
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=HARD_DELETE_GRACE_DAYS)
        expired = (
            db.query(ScanUpload)
            .filter(
                ScanUpload.deleted_at.isnot(None),
                ScanUpload.deleted_at < cutoff,
            )
            .all()
        )
        for upload in expired:
            live = (
                db.query(VulnerabilityFinding.id)
                .filter(VulnerabilityFinding.scan_upload_id == upload.id,
                        VulnerabilityFinding.deleted_at.is_(None))
                .count()
            )
            if live:
                kept_live += 1
                logger.warning("Kept soft-deleted upload %s: %d live finding(s) still reference it",
                               upload.id, live)
                continue
            finding_ids = [
                r[0]
                for r in db.query(VulnerabilityFinding.id)
                .filter(VulnerabilityFinding.scan_upload_id == upload.id)
                .all()
            ]
            if finding_ids:
                db.execute(
                    delete(GeneratedScript).where(
                        and_(
                            GeneratedScript.vulnerability_id.in_(finding_ids),
                            GeneratedScript.deleted_at.isnot(None),
                        )
                    )
                )
                db.execute(
                    delete(VulnerabilityFinding).where(
                        and_(
                            VulnerabilityFinding.id.in_(finding_ids),
                            VulnerabilityFinding.deleted_at.isnot(None),
                        )
                    )
                )
            _remove_files(upload)
            upload_id = upload.id
            db.expunge(upload)                       # avoid ORM delete-orphan cascade
            db.execute(delete(ScanUpload).where(ScanUpload.id == upload_id))
            hard_deleted += 1
            logger.info("Hard-deleted upload %s, soft-deleted findings=%d", upload_id, len(finding_ids))
        db.commit()
        return {"hard_deleted": hard_deleted, "kept_with_live_findings": kept_live}
    finally:
        db.close()
