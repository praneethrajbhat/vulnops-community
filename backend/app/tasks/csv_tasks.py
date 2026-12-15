"""
tasks/csv_tasks.py

Celery task for async CSV parsing.

Flow:
  1. Receives upload_id, tenant_id, and /tmp file path
  2. Immediately validates the file exists
  3. Parses row by row — writes Redis progress every 50 rows
  4. Deletes /tmp file BEFORE any DB writes (sensitive data gone ASAP)
  5. Stores sanitised findings in DB
  6. Dispatches alt solution generation
  7. Updates ScanUpload status to COMPLETED or FAILED

Redis progress key: upload_progress:{upload_id}
  {
    "status": "parsing" | "classifying" | "completed" | "failed",
    "processed": 245,
    "total": 1000,
    "inserted": 240,
    "skipped": 5,
    "errors": 0,
    "error_message": null
  }
Key TTL: 1 hour (upload list polling uses DB status after task completes)
"""

import json
import logging
import os
import tempfile

import redis

from app.celery_app import celery
from app.database import SessionLocal
from app.models.upload import ScanUpload, UploadStatus
from app.services.csv_parser import parse_and_store_csv

logger = logging.getLogger(__name__)

# Redis client — same db as Celery broker
from app.services.redis_client import get_redis

_redis = get_redis()  # P0 S20: from settings (prod default unchanged: localhost:6379/1)

PROGRESS_TTL = 3600  # 1 hour


def _set_progress(upload_id: str, data: dict):
    """Write progress to Redis with TTL."""
    try:
        _redis.setex(
            f"upload_progress:{upload_id}",
            PROGRESS_TTL,
            json.dumps(data),
        )
    except Exception as e:
        logger.warning("Failed to write upload progress to Redis: %s", e)


def _clear_progress(upload_id: str):
    """Remove progress key — task is done, DB is source of truth."""
    try:
        _redis.delete(f"upload_progress:{upload_id}")
    except Exception:
        pass


@celery.task(name="csv.parse_upload", bind=True, max_retries=0)
def parse_upload_task(self, upload_id: str, tenant_id: str, tmp_path: str):
    """
    Parse a Tenable CSV from a /tmp path.

    The tmp file is deleted immediately after being read into memory,
    before any DB writes occur.
    """
    logger.info("parse_upload_task started — upload=%s tmp=%s", upload_id, tmp_path)

    _set_progress(upload_id, {
        "status": "parsing",
        "processed": 0,
        "total": 0,
        "inserted": 0,
        "skipped": 0,
        "errors": 0,
        "error_message": None,
    })

    db = SessionLocal()
    try:
        upload = db.get(ScanUpload, upload_id)
        if not upload:
            logger.error("ScanUpload %s not found", upload_id)
            _clear_progress(upload_id)
            return

        upload.status = UploadStatus.PARSING
        db.commit()

        # --- Parse (tmp file deleted inside parse_and_store_csv) ---
        result = parse_and_store_csv(
            db=db,
            scan_upload_id=upload_id,
            tenant_id=tenant_id,
            file_path=tmp_path,
            progress_callback=lambda processed, total, inserted, skipped: _set_progress(
                upload_id,
                {
                    "status": "parsing",
                    "processed": processed,
                    "total": total,
                    "inserted": inserted,
                    "skipped": skipped,
                    "errors": 0,
                    "error_message": None,
                },
            ),
        )

        # --- Update upload record ---
        upload.status = UploadStatus.COMPLETED
        upload.row_count = result.total_rows
        upload.parsed_count = result.inserted
        upload.error_count = result.errors
        upload.error_message = (
            f"{result.skipped} duplicates skipped. "
            + (f"{result.errors} rows had errors." if result.errors else "")
        ).strip() or None
        db.commit()

        _set_progress(upload_id, {
            "status": "completed",
            "processed": result.total_rows,
            "total": result.total_rows,
            "inserted": result.inserted,
            "skipped": result.skipped,
            "errors": result.errors,
            "error_message": upload.error_message,
        })

        logger.info(
            "parse_upload_task complete — upload=%s inserted=%d skipped=%d errors=%d",
            upload_id, result.inserted, result.skipped, result.errors,
        )

    except Exception as e:
        import traceback
        traceback.print_exc()

        # Ensure tmp file is cleaned up even on failure
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        # P0 S18: our own validation messages (ValueError) are shown;
        # anything else is replaced by a generic message + error id.
        if isinstance(e, ValueError):
            client_msg = str(e)[:500]
        else:
            from app.services.security.errors import logged_error
            client_msg = logged_error("Upload processing failed", e)

        try:
            upload = db.get(ScanUpload, upload_id)
            if upload:
                upload.status = UploadStatus.FAILED
                upload.error_message = client_msg
                db.commit()
        except Exception:
            pass

        _set_progress(upload_id, {
            "status": "failed",
            "processed": 0,
            "total": 0,
            "inserted": 0,
            "skipped": 0,
            "errors": 1,
            "error_message": client_msg,
        })

        logger.error("parse_upload_task failed — upload=%s error=%s", upload_id, e)
        raise

    finally:
        db.close()
        # Belt-and-suspenders: always try to clean up tmp file
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
                logger.info("Cleaned up tmp file %s", tmp_path)
            except OSError as e:
                logger.warning("Could not delete tmp file %s: %s", tmp_path, e)
