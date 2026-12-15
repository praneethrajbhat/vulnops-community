"""
script_file_manager.py — Persists generated scripts to disk.

Directory structure:
  {SCRIPTS_DIR}/{plugin_id}/{plugin_id}_{type}.txt        — current version
  {SCRIPTS_DIR}/{plugin_id}/archive/{plugin_id}_{type}_{timestamp}.old — previous versions

SCRIPTS_DIR defaults to backend/generated_scripts/ but is configurable
via SCRIPTS_DIR env var (for on-prem installation wizard).
"""
import os
import re
import shutil
import logging
from datetime import datetime, timezone
from pathlib import Path
from app.models.script import ScriptType

logger = logging.getLogger(__name__)

# Default: backend/generated_scripts/
# Override via SCRIPTS_DIR env var (on-prem installation wizard sets this)
_DEFAULT_SCRIPTS_DIR = Path(__file__).parent.parent.parent / "generated_scripts"
from app.config import get_settings as _get_settings

SCRIPTS_DIR = Path(
    os.environ.get("SCRIPTS_DIR") or _get_settings().SCRIPTS_DIR or str(_DEFAULT_SCRIPTS_DIR)
)

SCRIPT_TYPE_LABEL = {
    ScriptType.DETECTION:   "detection",
    ScriptType.REMEDIATION: "remediation",
    ScriptType.ROLLBACK:    "rollback",
}


_PLUGIN_ID_RE = re.compile(r"[0-9]{1,10}")
_TENANT_ID_RE = re.compile(r"[0-9A-Za-z-]{1,64}")


class UnsafeScriptPath(ValueError):
    """Raised when an identifier could escape SCRIPTS_DIR (P0 S06)."""


def validate_plugin_id(plugin_id) -> str:
    pid = str(plugin_id or "")
    if not _PLUGIN_ID_RE.fullmatch(pid):
        raise UnsafeScriptPath("plugin_id must be 1-10 digits")
    return pid


def _validate_tenant_id(tenant_id) -> str:
    tid = str(tenant_id or "")
    if not _TENANT_ID_RE.fullmatch(tid):
        raise UnsafeScriptPath("invalid tenant_id")
    return tid


def _inside_scripts_dir(path: Path) -> Path:
    base = SCRIPTS_DIR.resolve()
    resolved = path.resolve()
    if resolved != base and base not in resolved.parents:
        raise UnsafeScriptPath("path escapes SCRIPTS_DIR")
    return resolved


def _get_paths(tenant_id: str, plugin_id: str, script_type: ScriptType) -> tuple[Path, Path]:
    """
    Returns (current_file_path, archive_dir_path) for a tenant + plugin + type.

    P0 S05/S06: files are tenant-scoped (SCRIPTS_DIR/<tenant_id>/<plugin_id>/)
    and identifiers are validated, so tenants cannot overwrite each other and
    no identifier can escape SCRIPTS_DIR.
    """
    tid = _validate_tenant_id(tenant_id)
    pid = validate_plugin_id(plugin_id)
    label = SCRIPT_TYPE_LABEL[script_type]
    plugin_dir = _inside_scripts_dir(SCRIPTS_DIR / tid / pid)
    archive_dir = plugin_dir / "archive"
    current_file = plugin_dir / f"{pid}_{label}.txt"
    return current_file, archive_dir


def _legacy_current_file(plugin_id: str, script_type: ScriptType) -> Path:
    """Pre-P0 layout (SCRIPTS_DIR/<plugin_id>/), shared by all tenants. Read-only."""
    pid = validate_plugin_id(plugin_id)
    return _inside_scripts_dir(SCRIPTS_DIR / pid / f"{pid}_{SCRIPT_TYPE_LABEL[script_type]}.txt")


def save_script_to_disk(
    tenant_id: str,
    plugin_id: str,
    script_type: ScriptType,
    content: str,
) -> Path:
    """
    Save a generated script to disk (tenant-scoped).
    If a current version exists, archive it with a timestamp before overwriting.
    Returns the path of the saved file. Legacy files are never modified.
    """
    current_file, archive_dir = _get_paths(tenant_id, plugin_id, script_type)
    label = SCRIPT_TYPE_LABEL[script_type]
    pid = validate_plugin_id(plugin_id)

    # Create directories
    current_file.parent.mkdir(parents=True, exist_ok=True)
    archive_dir.mkdir(parents=True, exist_ok=True)

    # Archive existing file if present
    if current_file.exists():
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        archive_name = f"{pid}_{label}_{timestamp}.old"
        archive_path = archive_dir / archive_name
        shutil.copy2(current_file, archive_path)
        logger.info(f"Archived previous script to {archive_path}")

    # Write new file
    current_file.write_text(content, encoding="utf-8")
    logger.info(f"Saved script to {current_file}")
    return current_file


def get_script_path(tenant_id: str, plugin_id: str, script_type: ScriptType) -> Path | None:
    """Current file for this tenant; falls back to the legacy shared layout."""
    current_file, _ = _get_paths(tenant_id, plugin_id, script_type)
    if current_file.exists():
        return current_file
    legacy = _legacy_current_file(plugin_id, script_type)
    return legacy if legacy.exists() else None


def list_archives(tenant_id: str, plugin_id: str, script_type: ScriptType) -> list[Path]:
    """Returns all archived versions for a tenant + plugin + type, newest first."""
    _, archive_dir = _get_paths(tenant_id, plugin_id, script_type)
    label = SCRIPT_TYPE_LABEL[script_type]
    if not archive_dir.exists():
        return []
    files = sorted(
        archive_dir.glob(f"{validate_plugin_id(plugin_id)}_{label}_*.old"),
        reverse=True,
    )
    return list(files)


def delete_tenant_plugin_scripts(tenant_id: str, plugin_id: str) -> int:
    """Delete this tenant's current script files for a plugin (archives kept).
    Never touches the legacy shared layout or other tenants. Returns count."""
    removed = 0
    for st in SCRIPT_TYPE_LABEL:
        current_file, _ = _get_paths(tenant_id, plugin_id, st)
        if current_file.exists():
            current_file.unlink()
            removed += 1
    return removed
