"""
csv_parser.py — Parses Tenable Vulnerability Management CSV exports.

Key changes vs previous version:
  - Accepts optional progress_callback(processed, total, inserted, skipped)
    called every 50 rows — used by Celery task to write Redis progress
  - Deletes the /tmp source file IMMEDIATELY after reading all rows into
    memory, before any DB writes. Sensitive data is gone within seconds.
  - Added two new optional columns:
      definition.vpr_v2.age_of_vuln
      asset.operating_system  → stored in vulnerability_findings.os_name
  - Added three exploitability columns already in ALLOWED_COLUMNS

Deduplication: one VulnerabilityFinding per plugin_id per tenant.
If a finding already exists it is skipped and counted in result.skipped.
"""

import csv
import logging
import os
import re
from typing import Callable, Optional
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.vulnerability import VulnerabilityFinding, SeverityLevel
from app.models.upload import ScanUpload, UploadStatus
from app.services.classifier import classify

logger = logging.getLogger(__name__)

# --- CSV Sanitisation Limits ---
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024   # 50MB hard cap
MAX_ROWS            = 10_000             # max findings per upload
MAX_FIELD_LENGTH    = 65_535            # max chars per field

# Columns we actually use — anything else is stripped
ALLOWED_COLUMNS = {
    # Core
    "definition.id",
    "definition.name",
    "definition.family",
    "definition.synopsis",
    "definition.description",
    "definition.solution",
    "definition.cvss3.base_score",
    "definition.vpr.score",
    "definition.unsupported_by_vendor",
    "severity",
    "output",
    # Exploitability
    "definition.exploitability_ease",
    "definition.exploited_by_malware",
    "definition.vpr_v2.drivers_on_cisa_kev",
    # Optional enrichment
    "definition.vpr_v2.age_of_vuln",
    "asset.operating_system",
}

PROGRESS_INTERVAL = 50  # write Redis progress every N rows

_OUTPUT_FIELD = re.compile(r"^\s*(path|install(?:ation)? path|installed version)\s*:\s*(.+)$", re.IGNORECASE)


def _installation_details(output: str) -> tuple[str | None, str | None]:
    path = version = None
    for line in output.splitlines():
        field = _OUTPUT_FIELD.fullmatch(line)
        if not field:
            continue
        label, value = field.groups()
        if label.lower() == "installed version":
            version = version or value.strip()[:256] or None
        else:
            path = path or value.strip() or None
        if path and version:
            break
    return path, version


class ParseResult:
    def __init__(self):
        self.total_rows: int = 0
        self.inserted: int = 0
        self.skipped: int = 0
        self.errors: int = 0
        self.error_details: list[str] = []


def _get(row: dict, col: str) -> str:
    value = (row.get(col) or "").strip()
    if len(value) > MAX_FIELD_LENGTH:
        logger.warning("Field %s truncated from %d to %d chars", col, len(value), MAX_FIELD_LENGTH)
        value = value[:MAX_FIELD_LENGTH]
    return value


def _parse_float(value: str) -> Optional[float]:
    try:
        return float(value) if value else None
    except (ValueError, TypeError):
        return None


def _parse_bool(value: str) -> bool:
    return value.strip().upper() in {"TRUE", "1", "YES"}


def _is_exploitable_row(row: dict) -> bool:
    ease = _get(row, "definition.exploitability_ease").lower()
    if "exploits are available" in ease or ease == "available":
        return True
    if _parse_bool(_get(row, "definition.exploited_by_malware")):
        return True
    if _parse_bool(_get(row, "definition.vpr_v2.drivers_on_cisa_kev")):
        return True
    return False


def _parse_severity(value: str) -> SeverityLevel:
    return {
        "critical": SeverityLevel.CRITICAL,
        "high":     SeverityLevel.HIGH,
        "medium":   SeverityLevel.MEDIUM,
        "low":      SeverityLevel.LOW,
    }.get(value.strip().lower(), SeverityLevel.INFO)


def parse_and_store_csv(
    db: Session,
    scan_upload_id: str,
    tenant_id: str,
    file_path: str,
    progress_callback: Optional[Callable[[int, int, int, int], None]] = None,
) -> ParseResult:
    """
    Parse a Tenable VM CSV export and store findings in the DB.

    IMPORTANT: The source file at file_path is deleted immediately after
    all rows are read into memory, before any DB writes occur.

    Args:
        db:                SQLAlchemy session
        scan_upload_id:    ID of the ScanUpload record (string)
        tenant_id:         Tenant ID (string)
        file_path:         Absolute path to /tmp CSV file
        progress_callback: Optional fn(processed, total, inserted, skipped)
                           called every PROGRESS_INTERVAL rows

    Returns:
        ParseResult summary
    """
    result = ParseResult()

    # --- Validate file size ---
    file_size = os.path.getsize(file_path)
    if file_size > MAX_FILE_SIZE_BYTES:
        raise ValueError(f"CSV file too large: {file_size} bytes (max {MAX_FILE_SIZE_BYTES})")

    upload = db.get(ScanUpload, scan_upload_id)
    if not upload:
        raise ValueError(f"ScanUpload {scan_upload_id} not found")

    # --- Step 1: Read all rows into memory ---
    rows_in_memory: list[dict] = []
    total_rows_in_file = 0

    try:
        with open(file_path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)

            if not reader.fieldnames:
                raise ValueError("CSV file appears to be empty or has no headers")

            required_cols = {"definition.id", "definition.name", "severity", "output"}
            missing = required_cols - set(reader.fieldnames)
            if missing:
                raise ValueError(
                    f"CSV missing required Tenable columns: {missing}. "
                    "Please export from Tenable Vulnerability Management."
                )

            for row in reader:
                total_rows_in_file += 1
                if total_rows_in_file > MAX_ROWS:
                    logger.warning("CSV exceeds MAX_ROWS=%d — truncating at %d", MAX_ROWS, MAX_ROWS)
                    break
                # Strip to allowed columns only
                sanitised = {k: v for k, v in row.items() if k in ALLOWED_COLUMNS}
                rows_in_memory.append(sanitised)

    finally:
        # --- Step 2: DELETE the source file immediately ---
        # This happens whether reading succeeded or failed.
        # Sensitive data (108 columns) is gone. We only keep the 15 allowed fields in memory.
        try:
            os.unlink(file_path)
            logger.info("Deleted tmp file %s after reading %d rows", file_path, total_rows_in_file)
        except OSError as e:
            logger.warning("Could not delete tmp file %s: %s", file_path, e)

    result.total_rows = len(rows_in_memory)

    # --- Step 3: Load existing plugin_ids for deduplication ---
    existing_plugin_ids: set[str] = set(
        row[0] for row in
        db.query(VulnerabilityFinding.plugin_id)
        .filter(VulnerabilityFinding.tenant_id == str(tenant_id))
        .filter(VulnerabilityFinding.deleted_at.is_(None))
        .all()
    )
    seen_in_run: set[str] = set()

    # --- Step 4: Process rows and insert findings ---
    for idx, row in enumerate(rows_in_memory):
        plugin_id = _get(row, "definition.id")

        if plugin_id in existing_plugin_ids:
            result.skipped += 1
            continue

        if plugin_id in seen_in_run:
            result.skipped += 1
            continue

        try:
            finding = _row_to_finding(row, scan_upload_id, tenant_id)
            db.add(finding)
            seen_in_run.add(plugin_id)
            existing_plugin_ids.add(plugin_id)
            result.inserted += 1
        except Exception as e:
            result.errors += 1
            msg = f"Row {idx + 2} (plugin={(plugin_id or 'unknown')[:16]!r}): {e}"
            result.error_details.append(msg)
            logger.warning("CSV parse error — %s", msg)

        # --- Progress callback every PROGRESS_INTERVAL rows ---
        processed = idx + 1
        if progress_callback and processed % PROGRESS_INTERVAL == 0:
            try:
                progress_callback(processed, result.total_rows, result.inserted, result.skipped)
            except Exception:
                pass  # never let progress reporting break the parse

    # Flush all findings to DB
    db.commit()

    logger.info(
        "CSV parse complete — upload=%s total=%d inserted=%d skipped=%d errors=%d",
        scan_upload_id, result.total_rows, result.inserted, result.skipped, result.errors,
    )

    return result


def _row_to_finding(
    row: dict,
    scan_upload_id: str,
    tenant_id: str,
) -> VulnerabilityFinding:
    """Convert one sanitised CSV row into a VulnerabilityFinding."""
    plugin_id = _get(row, "definition.id")
    if not plugin_id:
        raise ValueError("Missing definition.id (plugin ID)")
    # P0 S06: plugin IDs reach filesystem paths; Tenable IDs are numeric.
    from app.services.script_file_manager import UnsafeScriptPath, validate_plugin_id
    try:
        plugin_id = validate_plugin_id(plugin_id.strip())
    except UnsafeScriptPath:
        raise ValueError("Invalid definition.id (plugin ID must be 1-10 digits)")

    plugin_output = _get(row, "output")
    solution      = _get(row, "definition.solution")
    synopsis      = _get(row, "definition.synopsis")
    description   = _get(row, "definition.description")

    install_path, installed_version = _installation_details(plugin_output)

    pattern = classify(
        solution=solution,
        synopsis=synopsis,
        description=description,
        plugin_output=plugin_output,
        unsupported_by_vendor=_parse_bool(_get(row, "definition.unsupported_by_vendor")),
    )

    # Optional enrichment fields
    age_of_vuln = _get(row, "definition.vpr_v2.age_of_vuln") or None
    os_name     = _get(row, "asset.operating_system") or None

    return VulnerabilityFinding(
        tenant_id=str(tenant_id),
        scan_upload_id=str(scan_upload_id),
        plugin_id=plugin_id,
        plugin_name=_get(row, "definition.name"),
        plugin_family=_get(row, "definition.family") or None,
        synopsis=synopsis or None,
        description=description or None,
        solution=solution or None,
        severity=_parse_severity(_get(row, "severity")),
        cvss3_base_score=_parse_float(_get(row, "definition.cvss3.base_score")),
        vpr_score=_parse_float(_get(row, "definition.vpr.score")),
        plugin_output=plugin_output or None,
        install_path=install_path,
        installed_version=installed_version,
        remediation_pattern=pattern,
        is_exploitable=_is_exploitable_row(row),
        os_name=os_name,
        age_of_vuln=age_of_vuln,
    )
