"""
Deployment-note images (P0 S08).

Replaces the unauthenticated StaticFiles mount. A request must carry a valid,
unexpired signature (app/services/security/signed_url.py) issued by the notes
API to a user of the owning tenant. Strict filename pattern, no path joins of
user input beyond validated components, defensive response headers.
"""
import re
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse

from app.config import get_settings
from app.services.security import signed_url
from app.services.security.image_upload import CONTENT_TYPES

from app.services.security.http_headers import content_disposition
from app.services.security.errors import logged_error

router = APIRouter(prefix="/notes/images", tags=["Notes"])

_TENANT_RE = re.compile(r"[0-9A-Za-z-]{1,64}")
_FILE_RE = re.compile(r"[0-9a-f]{32}\.(png|jpg|gif|webp)")


@router.get("/{tenant_id}/{filename}")
def get_note_image(tenant_id: str, filename: str,
                   exp: str = Query(""), sig: str = Query("")):
    m = _FILE_RE.fullmatch(filename)
    if not _TENANT_RE.fullmatch(tenant_id) or not m:
        raise HTTPException(status_code=404, detail="Not found")
    if not signed_url.verify(tenant_id, filename, exp, sig):
        raise HTTPException(status_code=404, detail="Not found")
    base = Path(get_settings().NOTES_DIR).resolve()
    path = (base / tenant_id / filename).resolve()
    if base not in path.parents or not path.is_file():
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(
        path,
        media_type=CONTENT_TYPES[m.group(1)],
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": content_disposition(filename, "inline"),
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "private, max-age=300",
        },
    )
