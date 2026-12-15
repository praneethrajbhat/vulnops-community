"""Imported vulnerability findings and manual deployment notes."""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.database import get_db
from app.dependencies import get_current_user, get_effective_tenant_id
from app.models.script import GeneratedScript
from app.models.user import User
from app.models.vulnerability import VulnerabilityFinding, SeverityLevel

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


class VulnerabilityListItem(BaseModel):
    id: str
    plugin_id: str
    plugin_name: str
    plugin_family: Optional[str]
    severity: str
    cvss3_base_score: Optional[float]
    vpr_score: Optional[float]
    remediation_pattern: Optional[str]
    installed_version: Optional[str]
    install_path: Optional[str]
    is_exploitable: bool = False
    created_at: str
    class Config:
        from_attributes = True


class VulnerabilityDetail(BaseModel):
    id: str
    plugin_id: str
    plugin_name: str
    plugin_family: Optional[str]
    severity: str
    cvss3_base_score: Optional[float]
    vpr_score: Optional[float]
    synopsis: Optional[str]
    description: Optional[str]
    solution: Optional[str]
    plugin_output: Optional[str]
    install_path: Optional[str]
    installed_version: Optional[str]
    remediation_pattern: Optional[str]
    scan_upload_id: Optional[str]
    # --- alt solution fields ---
    is_exploitable: bool = False
    created_at: str
    updated_at: str
    class Config:
        from_attributes = True


class PaginatedVulnerabilities(BaseModel):
    items: list[VulnerabilityListItem]
    total: int
    page: int
    page_size: int
    pages: int
    severity_counts: dict
    exploitable_count: int
    exploitable_count: int


@router.get("", response_model=PaginatedVulnerabilities)
def list_vulnerabilities(
    severity: Optional[str] = Query(None),
    pattern: Optional[str] = Query(None),
    upload_id: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    exploitable: Optional[bool] = Query(None),
    cvss_min: Optional[float] = Query(None),
    cvss_max: Optional[float] = Query(None),
    family: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    query = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.tenant_id == tenant_id,
        VulnerabilityFinding.deleted_at.is_(None),
    )
    if severity:
        try:
            sev = SeverityLevel(severity.capitalize())
            query = query.filter(VulnerabilityFinding.severity == sev)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid severity: {severity}")
    if pattern:
        query = query.filter(VulnerabilityFinding.remediation_pattern == pattern.lower())
    if family:
        if family == "Windows":
            query = query.filter(VulnerabilityFinding.plugin_family.in_(["Windows", "Windows : Microsoft Bulletins"]))
        else:
            query = query.filter(VulnerabilityFinding.plugin_family == family)
    if upload_id:
        query = query.filter(VulnerabilityFinding.scan_upload_id == upload_id)
    if search:
        term = f"%{search}%"
        query = query.filter(
            VulnerabilityFinding.plugin_name.ilike(term) |
            VulnerabilityFinding.plugin_id.ilike(term) |
            VulnerabilityFinding.synopsis.ilike(term) |
            VulnerabilityFinding.installed_version.ilike(term)
        )

    if exploitable:
        query = query.filter(VulnerabilityFinding.is_exploitable == True)
    if cvss_min is not None:
        query = query.filter(VulnerabilityFinding.cvss3_base_score >= cvss_min)
    if cvss_max is not None:
        query = query.filter(VulnerabilityFinding.cvss3_base_score <= cvss_max)
    total = query.count()
    pages = max(1, (total + page_size - 1) // page_size)
    offset = (page - 1) * page_size
    findings = query.order_by(VulnerabilityFinding.created_at.desc()).offset(offset).limit(page_size).all()

    items = []
    for f in findings:
        items.append(VulnerabilityListItem(
            id=f.id,
            plugin_id=f.plugin_id,
            plugin_name=f.plugin_name,
            plugin_family=f.plugin_family,
            severity=f.severity.value if f.severity else "Unknown",
            cvss3_base_score=f.cvss3_base_score,
            vpr_score=f.vpr_score,
            remediation_pattern=f.remediation_pattern if f.remediation_pattern else None,
            is_exploitable=f.is_exploitable or False,
            installed_version=f.installed_version,
            install_path=f.install_path,
            created_at=f.created_at.isoformat(),
        ))

    # Severity counts — run against full filtered query (before pagination)
    from sqlalchemy import func, case
    severity_counts = {}
    for sev in SeverityLevel:
        severity_counts[sev.value] = query.filter(VulnerabilityFinding.severity == sev).count()
    exploitable_count = query.filter(VulnerabilityFinding.is_exploitable == True).count()

    return PaginatedVulnerabilities(items=items, total=total, page=page, page_size=page_size, pages=pages, severity_counts=severity_counts, exploitable_count=exploitable_count)


class BulkDeleteRequest(BaseModel):
    ids: list[str]


def _hard_delete_finding(db, finding_id: str, tenant_id: str):
    from pathlib import Path
    finding = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.id == finding_id,
        VulnerabilityFinding.tenant_id == tenant_id,
    ).first()
    if not finding:
        return False
    # P0 S05: remove only this tenant's current script files for the plugin
    # (the old code globbed *.ps1 in the shared directory and matched nothing).
    from app.services.script_file_manager import delete_tenant_plugin_scripts
    try:
        delete_tenant_plugin_scripts(tenant_id, finding.plugin_id)
    except (OSError, ValueError):
        pass
    db.query(GeneratedScript).filter(
        GeneratedScript.vulnerability_id == finding_id
    ).delete(synchronize_session=False)
    db.delete(finding)
    return True


@router.delete("/bulk", status_code=200)
def bulk_delete_vulnerabilities(
    body: BulkDeleteRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    role = str(current_user.role).lower()
    if "admin" not in role:
        raise HTTPException(403, "Admin access required")
    if not body.ids:
        raise HTTPException(422, "No IDs provided")
    if len(body.ids) > 200:
        raise HTTPException(422, "Maximum 200 findings per batch")
    deleted = sum(1 for fid in body.ids if _hard_delete_finding(db, fid, tenant_id))
    db.commit()
    return {"deleted": deleted, "not_found": len(body.ids) - deleted}


@router.delete("/{finding_id}", status_code=200)
def delete_vulnerability(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    role = str(current_user.role).lower()
    if "admin" not in role:
        raise HTTPException(403, "Admin access required")
    result = _hard_delete_finding(db, finding_id, tenant_id)
    if not result:
        raise HTTPException(404, "Vulnerability not found")
    db.commit()
    return {"deleted": 1}


@router.get("/{finding_id}", response_model=VulnerabilityDetail)
def get_vulnerability(
    finding_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    finding = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.id == finding_id,
        VulnerabilityFinding.tenant_id == tenant_id,
        VulnerabilityFinding.deleted_at.is_(None),
    ).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    return VulnerabilityDetail(
        id=finding.id,
        plugin_id=finding.plugin_id,
        plugin_name=finding.plugin_name,
        plugin_family=finding.plugin_family,
        severity=finding.severity.value if finding.severity else "Unknown",
        cvss3_base_score=finding.cvss3_base_score,
        vpr_score=finding.vpr_score,
        synopsis=finding.synopsis,
        description=finding.description,
        solution=finding.solution,
        plugin_output=finding.plugin_output,
        install_path=finding.install_path,
        installed_version=finding.installed_version,
        remediation_pattern=finding.remediation_pattern if finding.remediation_pattern else None,
        is_exploitable=finding.is_exploitable or False,
        scan_upload_id=finding.scan_upload_id,
        created_at=finding.created_at.isoformat(),
        updated_at=finding.updated_at.isoformat(),
    )


class DeploymentNotesRequest(BaseModel):
    notes: str


@router.patch("/{finding_id}/notes")
def update_deployment_notes(
    finding_id: str,
    body: DeploymentNotesRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """Save rich text deployment notes for a vulnerability. Admin/tenant_admin only."""
    from app.services.authz import require_admin

    require_admin(current_user)

    finding = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.id == finding_id,
        VulnerabilityFinding.tenant_id == tenant_id,
        VulnerabilityFinding.deleted_at.is_(None),
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    # P0 S07: store only allowlisted HTML; images must be this tenant's.
    from app.services.security.html_sanitize import sanitize_notes_html

    if len(body.notes or "") > 1_000_000:
        raise HTTPException(status_code=413, detail="Notes too large")
    finding.deployment_notes = sanitize_notes_html(body.notes, tenant_id)
    db.commit()

    return {"id": finding.id, "message": "Deployment notes saved"}


@router.get("/{finding_id}/notes")
def get_deployment_notes(
    finding_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """Get deployment notes for a vulnerability."""
    finding = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.id == finding_id,
        VulnerabilityFinding.tenant_id == tenant_id,
        VulnerabilityFinding.deleted_at.is_(None),
    ).first()

    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    # P0 S07/S08: sanitise on read (covers rows stored before P0) and turn
    # image paths into short-lived signed URLs.
    return {"id": finding.id, "notes": _notes_for_display(finding.deployment_notes, tenant_id)}


def _notes_for_display(raw, tenant_id: str) -> str:
    import re

    from app.services.security import signed_url
    from app.services.security.html_sanitize import sanitize_notes_html

    clean = sanitize_notes_html(raw, tenant_id)

    def _sub(m):
        # Only sign the caller's own organisation's images: note text can contain a
        # src="..." string naming another tenant (Sweep 1 C14, signing oracle).
        if m.group(1) != str(tenant_id):
            return m.group(0)
        return f'src="{signed_url.sign(m.group(1), m.group(2))}"'.replace("&", "&amp;")

    return re.sub(
        r'src="/api/notes/images/([0-9A-Za-z-]{1,64})/([0-9a-f]{32}\.(?:png|jpg|gif|webp))"',
        _sub,
        clean,
    )


@router.get("/notes/search")
def search_notes(
    q: str = Query("", description="Search term"),
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    """Search vulnerabilities that have deployment notes -- for import feature."""
    query = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.tenant_id == tenant_id,
        VulnerabilityFinding.deleted_at.is_(None),
        VulnerabilityFinding.deployment_notes != None,
        VulnerabilityFinding.deployment_notes != "",
    )

    if q:
        query = query.filter(
            VulnerabilityFinding.plugin_name.ilike(f"%{q}%")
        )

    findings = query.limit(10).all()
    from app.services.security.html_sanitize import notes_plain_text

    return [
        {
            "id": f.id,
            "plugin_id": f.plugin_id,
            "plugin_name": f.plugin_name,
            # P0 S07: plain text only (was raw HTML rendered with innerHTML)
            "notes_preview": notes_plain_text(f.deployment_notes, 120),
        }
        for f in findings
    ]


@router.post("/notes/image")
async def upload_notes_image(
    file: UploadFile,
    tenant_id: str = Depends(get_effective_tenant_id),
    current_user: User = Depends(get_current_user),
):
    """Upload an image for deployment notes. Returns a short-lived signed URL.

    P0 S09: the client's Content-Type and filename are ignored; the bytes must
    be a real PNG/JPEG/GIF/WEBP and are re-encoded before storage.
    """
    import uuid
    from pathlib import Path

    from app.config import get_settings as _get_settings
    from app.services.authz import require_admin
    from app.services.security import signed_url
    from app.services.security.image_upload import InvalidImage, MAX_BYTES, validate_and_reencode

    require_admin(current_user)

    content = await file.read(MAX_BYTES + 1)
    try:
        from starlette.concurrency import run_in_threadpool
        clean, ext = await run_in_threadpool(validate_and_reencode, content)
    except InvalidImage as e:
        raise HTTPException(status_code=400, detail=str(e))

    filename = f"{uuid.uuid4().hex}.{ext}"
    upload_dir = Path(_get_settings().NOTES_DIR) / str(tenant_id)
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / filename).write_bytes(clean)

    return {"url": signed_url.sign(str(tenant_id), filename)}


@router.get("/by-plugin/{plugin_id}")
def get_vulnerability_by_plugin(
    plugin_id: str,
    db: Session = Depends(get_db),
    tenant_id: str = Depends(get_effective_tenant_id),
):
    finding = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.plugin_id == plugin_id,
        VulnerabilityFinding.tenant_id == tenant_id,
        VulnerabilityFinding.deleted_at.is_(None),
    ).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    return VulnerabilityDetail(
        id=finding.id,
        plugin_id=finding.plugin_id,
        plugin_name=finding.plugin_name,
        plugin_family=finding.plugin_family,
        severity=finding.severity.value if finding.severity else "Unknown",
        cvss3_base_score=finding.cvss3_base_score,
        vpr_score=finding.vpr_score,
        synopsis=finding.synopsis,
        description=finding.description,
        solution=finding.solution,
        plugin_output=finding.plugin_output,
        install_path=finding.install_path,
        installed_version=finding.installed_version,
        remediation_pattern=finding.remediation_pattern if finding.remediation_pattern else None,
        is_exploitable=finding.is_exploitable or False,
        scan_upload_id=finding.scan_upload_id,
        created_at=finding.created_at.isoformat(),
        updated_at=finding.updated_at.isoformat(),
    )
