"""

Changes vs previous version:
  - POST /api/uploads:
      - Streams file to /tmp (NOT uploads dir) using a secure temp file
      - Creates ScanUpload record with status=pending
      - Fires parse_upload_task Celery task
      - Returns immediately with {upload_id, status, filename}
      - No synchronous parsing — no timeout risk
  - GET /api/uploads/{upload_id}/status  (NEW)
      - Returns Redis progress if task is running
      - Falls back to DB status when task is complete
      - Used by frontend to poll progress
  - Download: unchanged (works from DB-reconstructed sanitised CSV)
  - Delete: unchanged
  - Alt solution dispatch moved into csv_tasks.py
"""
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional
from uuid import uuid4

import redis
from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user, get_effective_tenant_id
from app.models.audit_log import AuditAction
from app.models.script import GeneratedScript
from app.models.upload import ScanUpload, UploadStatus
from app.models.user import User
from app.models.vulnerability import VulnerabilityFinding
from app.services.audit_service import write_audit_log

from app.services.security.http_headers import content_disposition
from app.services.security.errors import logged_error

router = APIRouter(tags=["uploads"])

# Redis client — same db as Celery
from app.services.redis_client import get_redis

_redis = get_redis()  # P0 S20: from settings (prod default unchanged: localhost:6379/1)

# Max upload size: 50MB
MAX_UPLOAD_BYTES = 100 * 1024 * 1024


# ---------- schemas ----------

class UploadOut(BaseModel):
    id: str
    filename: str
    status: str
    finding_count: int
    created_at: datetime
    file_purged_at: Optional[datetime] = None
    file_available: bool

    class Config:
        from_attributes = True


class UploadStatusOut(BaseModel):
    upload_id: str
    status: str
    processed: int
    total: int
    inserted: int
    skipped: int
    errors: int
    error_message: Optional[str] = None


class DeletePayload(BaseModel):
    mode: Literal["file_only", "full"]
    confirm_filename: Optional[str] = None


# ---------- helpers ----------

def _serialize(u: ScanUpload) -> dict:
    return {
        "id": u.id,
        "filename": u.original_filename,
        "status": u.status,
        "finding_count": u.parsed_count or 0,
        "created_at": u.created_at,
        "file_purged_at": u.file_purged_at,
        # No file stored anymore — file_available is always False for new uploads
        # For legacy uploads that still have files on disk, we leave this as-is
        "file_available": False,
    }


def _get_redis_progress(upload_id: str) -> Optional[dict]:
    try:
        raw = _redis.get(f"upload_progress:{upload_id}")
        if raw:
            return json.loads(raw)
    except Exception:
        pass
    return None


# ---------- list ----------

@router.get("", response_model=list[UploadOut])
def list_uploads(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    rows = (
        db.query(ScanUpload)
        .filter(
            ScanUpload.tenant_id == tenant_id,
            ScanUpload.deleted_at.is_(None),
        )
        .order_by(ScanUpload.created_at.desc())
        .all()
    )
    return [_serialize(r) for r in rows]


# ---------- upload (async) ----------

@router.post("", status_code=202)
async def upload_csv(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """
    Accept a CSV upload, write to /tmp, fire Celery task, return immediately.

    The /tmp file is deleted inside the Celery task immediately after all
    rows are read into memory — before any DB writes occur.
    """
    role = user.role.upper() if hasattr(user.role, "upper") else str(user.role).upper()
    if role not in ("SUPERADMIN", "TENANT_ADMIN"):
        raise HTTPException(status_code=403, detail="Only admins can upload scans")
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(400, "Only .csv files accepted")

    upload_id = str(uuid4())
    safe_name = (file.filename or "upload.csv").replace("/", "_").replace("\\", "_")

    # --- Write to /tmp using a secure named temp file ---
    # NamedTemporaryFile with delete=False so Celery can open it by path
    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".csv", prefix=f"vulnops_{upload_id}_")

    try:
        total_bytes = 0
        with os.fdopen(tmp_fd, "wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)  # 1MB chunks
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_BYTES:
                    # Delete tmp file and bail
                    out.close()
                    os.unlink(tmp_path)
                    raise HTTPException(413, f"File too large. Maximum size is 50MB.")
                out.write(chunk)
    except HTTPException:
        raise
    except Exception as e:
        # Clean up tmp file on any write error
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise HTTPException(500, logged_error("Failed to receive file", e))

    # --- Create ScanUpload record ---
    upload = ScanUpload(
        id=upload_id,
        tenant_id=str(tenant_id),
        original_filename=safe_name,
        status=UploadStatus.PENDING,
        row_count=0,
    )
    db.add(upload)
    db.commit()

    # --- Fire Celery task ---
    try:
        from app.tasks.csv_tasks import parse_upload_task
        parse_upload_task.delay(upload_id, str(tenant_id), tmp_path)
    except Exception as e:
        # If Celery is down, clean up and fail gracefully
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        upload.status = UploadStatus.FAILED
        upload.error_message = logged_error("Failed to queue parse task", e)
        db.commit()
        raise HTTPException(500, logged_error("Failed to queue upload for processing", e))

    return {
        "upload_id": upload_id,
        "filename": safe_name,
        "status": "pending",
        "message": "Upload received. Parsing in background.",
    }


# ---------- status (poll endpoint) ----------

@router.get("/{upload_id}/status", response_model=UploadStatusOut)
def get_upload_status(
    upload_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """
    Poll upload parse progress.

    Returns Redis live progress while task is running.
    Falls back to DB status once task completes (Redis key expired or deleted).
    """
    upload = (
        db.query(ScanUpload)
        .filter(
            ScanUpload.id == upload_id,
            ScanUpload.tenant_id == str(tenant_id),
            ScanUpload.deleted_at.is_(None),
        )
        .first()
    )
    if not upload:
        raise HTTPException(404, "Upload not found")

    # Try Redis first (task is still running)
    progress = _get_redis_progress(upload_id)
    if progress:
        return UploadStatusOut(
            upload_id=upload_id,
            status=progress.get("status", "parsing"),
            processed=progress.get("processed", 0),
            total=progress.get("total", 0),
            inserted=progress.get("inserted", 0),
            skipped=progress.get("skipped", 0),
            errors=progress.get("errors", 0),
            error_message=progress.get("error_message"),
        )

    # Fall back to DB status
    return UploadStatusOut(
        upload_id=upload_id,
        status=upload.status,
        processed=upload.row_count or 0,
        total=upload.row_count or 0,
        inserted=upload.parsed_count or 0,
        skipped=0,
        errors=upload.error_count or 0,
        error_message=upload.error_message,
    )


# ---------- download ----------

@router.get("/{upload_id}/download")
def download_upload(
    upload_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """
    Reconstruct a sanitised CSV from DB findings and stream to browser.

    The original file is never stored. This generates a clean CSV
    containing only the allowed columns from the parsed findings.
    """
    upload = (
        db.query(ScanUpload)
        .filter(
            ScanUpload.id == upload_id,
            ScanUpload.tenant_id == str(tenant_id),
            ScanUpload.deleted_at.is_(None),
        )
        .first()
    )
    if not upload:
        raise HTTPException(404, "Upload not found")

    if upload.status not in (UploadStatus.COMPLETED, UploadStatus.PARSED):
        raise HTTPException(400, "Upload has not completed parsing yet")

    # Fetch findings for this upload
    findings = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.scan_upload_id == upload_id,
            VulnerabilityFinding.tenant_id == str(tenant_id),
            VulnerabilityFinding.deleted_at.is_(None),
        )
        .all()
    )

    if not findings:
        raise HTTPException(404, "No findings found for this upload")

    write_audit_log(
        db=db,
        user_id=user.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        actor_id=user.id,
        action=AuditAction.UPLOAD_DOWNLOADED,
        detail=f"upload_id={upload_id} filename={upload.original_filename} findings={len(findings)}",
    )
    db.commit()

    # --- Reconstruct sanitised CSV from DB ---
    import csv

    from app.services.vm.exports import safe as _safe_cell
    import io

    def generate_csv():
        buffer = io.StringIO()
        writer = csv.writer(buffer)

        # Header row — sanitised column names
        writer.writerow([
            "definition.id",
            "definition.name",
            "definition.family",
            "severity",
            "definition.cvss3.base_score",
            "definition.vpr.score",
            "definition.synopsis",
            "definition.solution",
            "definition.description",
            "output",
            "is_exploitable",
            "remediation_pattern",
            "installed_version",
            "install_path",
            "os_name",
        ])
        buffer.seek(0)
        yield buffer.read()
        buffer.seek(0)
        buffer.truncate()

        for f in findings:
            writer.writerow([_safe_cell(v) for v in [
                f.plugin_id or "",
                f.plugin_name or "",
                f.plugin_family or "",
                f.severity.value if f.severity else "",
                f.cvss3_base_score if f.cvss3_base_score is not None else "",
                f.vpr_score if f.vpr_score is not None else "",
                f.synopsis or "",
                f.solution or "",
                f.description or "",
                f.plugin_output or "",
                "TRUE" if f.is_exploitable else "FALSE",
                f.remediation_pattern or "",
                f.installed_version or "",
                f.install_path or "",
                getattr(f, "os_name", "") or "",
            ]])
            buffer.seek(0)
            yield buffer.read()
            buffer.seek(0)
            buffer.truncate()

    filename = upload.original_filename.replace(".csv", "_sanitised.csv")

    return StreamingResponse(
        generate_csv(),
        media_type="text/csv",
        headers={
            "Content-Disposition": content_disposition(filename),
            "X-Accel-Buffering": "no",
        },
    )


# ---------- delete ----------

@router.delete("/{upload_id}")
def delete_upload(
    upload_id: str,
    payload: DeletePayload,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    upload = (
        db.query(ScanUpload)
        .filter(
            ScanUpload.id == upload_id,
            ScanUpload.tenant_id == str(tenant_id),
            ScanUpload.deleted_at.is_(None),
        )
        .first()
    )
    if not upload:
        raise HTTPException(404, "Upload not found")
    role = user.role.upper() if hasattr(user.role, "upper") else str(user.role).upper()
    if role not in ("SUPERADMIN", "TENANT_ADMIN"):
        raise HTTPException(status_code=403, detail="Only admins can delete uploads")

    now = datetime.now(timezone.utc)

    if payload.mode == "file_only":
        # No physical file stored anymore — just mark as purged
        upload.file_purged_at = now
        write_audit_log(
            db=db,
            user_id=user.id,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            actor_id=user.id,
            action=AuditAction.UPLOAD_FILE_REMOVED,
            detail=f"upload_id={upload_id} filename={upload.original_filename}",
        )
        db.commit()
        return {"status": "ok", "mode": "file_only", "file_purged_at": now}

    # mode == "full"
    if payload.confirm_filename != upload.original_filename:
        raise HTTPException(
            400,
            "Confirmation filename does not match. Type the upload filename exactly to confirm.",
        )

    db.execute(
        update(ScanUpload).where(ScanUpload.id == upload_id).values(deleted_at=now)
    )
    finding_ids = [
        r[0]
        for r in db.query(VulnerabilityFinding.id)
        .filter(
            VulnerabilityFinding.scan_upload_id == upload_id,
            VulnerabilityFinding.tenant_id == str(tenant_id),
        )
        .all()
    ]
    if finding_ids:
        db.execute(
            update(VulnerabilityFinding)
            .where(VulnerabilityFinding.id.in_(finding_ids))
            .values(deleted_at=now)
        )
        db.execute(
            update(GeneratedScript)
            .where(GeneratedScript.vulnerability_id.in_(finding_ids))
            .values(deleted_at=now)
        )

    write_audit_log(
        db=db,
        user_id=user.id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        actor_id=user.id,
        action=AuditAction.UPLOAD_SOFT_DELETED,
        detail=(
            f"upload_id={upload_id} filename={upload.original_filename} "
            f"findings_soft_deleted={len(finding_ids)}"
        ),
    )
    db.commit()
    return {
        "status": "ok",
        "mode": "full",
        "findings_affected": len(finding_ids),
    }
