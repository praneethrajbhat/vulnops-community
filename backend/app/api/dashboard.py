"""Summary of imported organisation findings and scan uploads."""
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_effective_tenant_id
from app.models.upload import ScanUpload
from app.models.vulnerability import VulnerabilityFinding

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(db: Session = Depends(get_db), tenant_id: str = Depends(get_effective_tenant_id)):
    findings = (
        db.query(VulnerabilityFinding.severity, func.count(VulnerabilityFinding.id))
        .filter(VulnerabilityFinding.tenant_id == tenant_id, VulnerabilityFinding.deleted_at.is_(None))
        .group_by(VulnerabilityFinding.severity)
    )
    counts = {severity.value: count for severity, count in findings if severity is not None}
    uploads = db.query(ScanUpload).filter(ScanUpload.tenant_id == tenant_id, ScanUpload.deleted_at.is_(None)).count()
    return {"total_vulnerabilities": sum(counts.values()), "severity_counts": counts, "total_uploads": uploads}
