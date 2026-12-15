"""Organisation & client-estate administration for superadmins: impact preview,
archive / restore (reversible) and permanent deletion.

Safety model
- Targets are identified only by ID. Each estate must be given with the ID of the
  organisation it belongs to; any mismatch or unknown ID is refused (404), so a
  manipulated request cannot reach another organisation's estates.
- One deletion plan (built from the model metadata) drives both the preview
  counts and the delete, so the figures shown are what is removed.
- Delete needs a preview token (HMAC over actor, exact IDs and the counts, valid
  10 minutes) and the typed confirmation; the counts are re-checked under lock.
- Refused when it would remove the last active superadmin, when an upload is
  being received / parsed / saved, or (without a separate acknowledgement) when
  it targets the actor's own organisation.
- A full database dump is written and verified (pg_restore --list) before any
  row is deleted; if that fails nothing is deleted.
- All rows go in one transaction. Files (script files, note images, legacy
  upload files, VM staging) are removed afterwards, only inside their configured
  directories; failures are reported, not hidden.
- Every action writes an admin_audit_log tombstone (IDs, names, codes, counts).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from fastapi import HTTPException
from psycopg2.extensions import make_dsn, parse_dsn
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.admin_audit import AdminAuditLog
from app.models.base import Base
from app.models.tenant import Tenant
from app.models.upload import ScanUpload
from app.models.user import User, UserRole
from app.models.vm import ClientEstate, VmUploadBatch

TOKEN_TTL = 600
BULK_PHRASE = "DELETE SELECTED"
ACTIVE_BATCH = ("receiving", "parsing", "saving")      # batch statuses ("waiting" is an item status)
ACTIVE_SCAN = ("pending", "parsing", "generating")

CATEGORIES = {
    "users": "Users and memberships",
    "findings": "Vulnerability findings and snapshots",
    "tracker": "Tracker records",
    "risks": "Risk register records",
    "uploads": "Uploaded files and history",
    "inventory": "Server and inventory records",
    "other": "Reports, scripts and other associated data",
    "organisations": "Organisations and client estates",
}
TABLE_CATEGORY = {
    "users": "users", "user_estate_access": "users", "user_audit_logs": "users",
    "vm_findings": "findings", "vm_assets": "findings", "vm_plugins": "findings", "vulnerability_findings": "findings",
    "vm_trend_points": "findings", "vm_fix_events": "findings", "vm_fix_pins": "findings", "vm_derived_state": "findings",
    "intel_findings": "findings", "attack_chains": "findings",
    "vuln_tracker": "tracker", "vm_tracker_comments": "tracker", "tracker_tenants": "tracker",
    "vm_risks": "risks", "vm_risk_links": "risks", "vm_estate_rules": "risks",
    "vm_uploads": "uploads", "vm_upload_batches": "uploads", "scan_uploads": "uploads",
    "vm_inventory_sources": "inventory", "vm_inventory_items": "inventory", "vm_server_notes": "inventory",
    "vm_device_exclusions": "inventory", "vm_scan_health_devices": "inventory",
    "tenants": "organisations", "client_estates": "organisations",
}


# ── selection ─────────────────────────────────────────────────────────────
@dataclass
class Selection:
    tenants: list = field(default_factory=list)       # Tenant rows
    estates: list = field(default_factory=list)       # ClientEstate rows NOT inside a selected tenant
    covered: list = field(default_factory=list)       # estates removed with their selected organisation

    @property
    def tenant_ids(self) -> list:
        return sorted(t.id for t in self.tenants)

    @property
    def estate_ids(self) -> list:
        return sorted(e.id for e in self.estates)

    @property
    def size(self) -> int:
        return len(self.tenants) + len(self.estates)

    def targets(self, db: Session) -> dict:
        names = {t.id: t.name for t in db.query(Tenant).filter(Tenant.id.in_({e.tenant_id for e in self.estates}))}
        return {"tenants": [{"id": t.id, "name": t.name, "slug": t.slug,
                             "estates": sorted(e.code for e in self.covered if e.tenant_id == t.id)}
                            for t in sorted(self.tenants, key=lambda t: t.name)],
                "estates": [{"id": e.id, "code": e.code, "name": e.name, "tenant_id": e.tenant_id,
                             "tenant_name": names.get(e.tenant_id)} for e in sorted(self.estates, key=lambda e: e.code)]}


def resolve(db: Session, tenant_ids: Iterable[str], estates: Iterable[dict]) -> Selection:
    """IDs only. Each estate must carry the ID of its own organisation."""
    tids = sorted(set(tenant_ids or []))
    pairs = {(str(e.get("id") or ""), str(e.get("tenant_id") or "")) for e in (estates or [])}
    if not tids and not pairs:
        raise HTTPException(400, "Select at least one organisation or client estate")
    tenants = db.query(Tenant).filter(Tenant.id.in_(tids)).all() if tids else []
    if len(tenants) != len(tids):
        raise HTTPException(404, "Organisation not found")
    rows = {e.id: e for e in db.query(ClientEstate).filter(ClientEstate.id.in_([p[0] for p in pairs]))} if pairs else {}
    sel = Selection(tenants=tenants)
    for eid, tid in pairs:
        e = rows.get(eid)
        if e is None or e.tenant_id != tid:
            raise HTTPException(404, "Client estate not found in that organisation")
        (sel.covered if tid in tids else sel.estates).append(e)
    sel.covered += [e for e in db.query(ClientEstate).filter(ClientEstate.tenant_id.in_(tids))
                    if e not in sel.covered] if tids else []
    return sel


# ── deletion plan ─────────────────────────────────────────────────────────
@dataclass
class Step:
    table: str
    where: str
    kind: str = "delete"          # delete | nullify (keep the row, clear a reference to a deleted user)
    column: str = ""


def _tables():
    return list(reversed(Base.metadata.sorted_tables))


def plan(sel: Selection) -> list[Step]:
    steps: list[Step] = []
    if sel.estate_ids:
        E = "ANY(:e)"
        for t in _tables():
            cols = t.c.keys()
            if t.name == "client_estates":
                continue
            if "estate_id" in cols:
                steps.append(Step(t.name, f"estate_id = {E}"))
                continue
            for fk in t.foreign_keys:
                parent = fk.column.table
                if parent.name != "client_estates" and "estate_id" in parent.c.keys():
                    steps.append(Step(t.name, f"{fk.parent.name} IN (SELECT id FROM {parent.name} WHERE estate_id = {E})"))
        steps.append(Step("client_estates", f"id = {E}"))
    if sel.tenant_ids:
        T = "ANY(:t)"
        doomed = f"(SELECT id FROM users WHERE tenant_id = {T})"
        # Rows that survive (other organisations, platform tables) keep their
        # history but lose the link to a deleted user.
        for t in _tables():
            for fk in t.foreign_keys:
                # user_audit_logs.user_id is deleted below, not nullified: nullifying it
                # first made that delete match nothing (Sweep 1 C16).
                if fk.column.table.name == "users" and fk.parent.nullable \
                        and not (t.name == "user_audit_logs" and fk.parent.name == "user_id"):
                    steps.append(Step(t.name, f"{fk.parent.name} IN {doomed}", "nullify", fk.parent.name))
        for t in _tables():
            cols = t.c.keys()
            if t.name == "tenants":
                continue
            if t.name == "user_audit_logs":
                steps.append(Step(t.name, f"user_id IN {doomed}"))
            elif t.name == "script_feedback":
                steps.append(Step(t.name, f"finding_id IN (SELECT id FROM vulnerability_findings WHERE tenant_id = {T}) "
                                          f"OR script_id IN (SELECT id FROM generated_scripts WHERE tenant_id = {T})"))
            else:
                if "tenant_id" in cols:
                    steps.append(Step(t.name, f"tenant_id = {T}"))
                for fk in t.foreign_keys:             # e.g. a deleted user's memberships elsewhere
                    if fk.column.table.name == "users" and not fk.parent.nullable:
                        steps.append(Step(t.name, f"{fk.parent.name} IN {doomed}"))
        steps.append(Step("tenants", f"id = {T}"))
    return _merge(steps)


def _merge(steps: list[Step]) -> list[Step]:
    """One DELETE per table (conditions OR-ed), in first-seen order, so counts are exact."""
    out: list[Step] = []
    seen: dict = {}
    for s in steps:
        if s.kind != "delete":
            out.append(s)
        elif s.table in seen:
            seen[s.table].where = f"({seen[s.table].where}) OR ({s.where})"
        else:
            seen[s.table] = Step(s.table, s.where)
            out.append(seen[s.table])
    return out


def _params(sel: Selection) -> dict:
    return {"t": sel.tenant_ids, "e": sel.estate_ids}


def count(db: Session, sel: Selection) -> dict:
    """Rows each table would lose (deletes only), plus per-category totals and files."""
    tables: dict = {}
    for s in plan(sel):
        if s.kind != "delete":
            continue
        n = db.execute(text(f"SELECT count(*) FROM {s.table} WHERE {s.where}"), _params(sel)).scalar() or 0
        tables[s.table] = tables.get(s.table, 0) + n
    cats = {k: 0 for k in CATEGORIES}
    for t, n in tables.items():
        cats[TABLE_CATEGORY.get(t, "other")] += n
    files = collect_files(db, sel)
    return {"tables": {k: v for k, v in sorted(tables.items()) if v},
            "categories": {k: {"label": CATEGORIES[k], "count": v} for k, v in cats.items()},
            "memberships": tables.get("user_estate_access", 0), "users": tables.get("users", 0),
            "files": len(files)}


# ── files ─────────────────────────────────────────────────────────────────
def _inside(base: str, p: Path) -> Optional[Path]:
    if not base:
        return None
    try:
        b, r = Path(base).resolve(), p.resolve()
    except OSError:
        return None
    return r if (b in r.parents and r.exists()) else None


def _scripts_dir() -> str:
    from app.services import script_file_manager
    return str(script_file_manager.SCRIPTS_DIR)


def collect_files(db: Session, sel: Selection) -> list[str]:
    """Files and folders that belong only to the selection, inside the app's own directories."""
    s = get_settings()
    out: list[Path] = []
    for tid in sel.tenant_ids:
        for base in (_scripts_dir(), s.NOTES_DIR):
            p = _inside(base, Path(base) / tid) if base else None
            if p:
                out.append(p)
        from app.tasks.retention_tasks import _upload_files
        for u in db.query(ScanUpload).filter(ScanUpload.tenant_id == tid):
            out += _upload_files(u)
        for b in db.query(VmUploadBatch).filter(VmUploadBatch.tenant_id == tid):
            p = _inside(s.VM_STAGING_DIR, Path(s.VM_STAGING_DIR) / b.id)
            if p:
                out.append(p)
    for b in _batches_for_estates(db, sel):
        p = _inside(s.VM_STAGING_DIR, Path(s.VM_STAGING_DIR) / b.id)
        if p:
            out.append(p)
    return sorted({str(p) for p in out})


def _item_estates(item) -> set:
    """Every estate an upload-batch item targets: the chosen/detected estate of a
    weekly item, and the per-estate summary of a scan-health item (Sweep 1 C15)."""
    i = item or {}
    out = {i.get("estate_id"), i.get("chosen_estate_id"), (i.get("detection") or {}).get("estate_id")}
    out |= {(s or {}).get("estate_id") for s in (i.get("estates") or []) if isinstance(s, dict)}
    return out - {None}


def _batches_for_estates(db: Session, sel: Selection) -> list:
    if not sel.estates:
        return []
    ids = set(sel.estate_ids)
    out = []
    for b in db.query(VmUploadBatch).filter(VmUploadBatch.tenant_id.in_({e.tenant_id for e in sel.estates}),
                                            VmUploadBatch.status.notin_(("saved", "cancelled", "expired"))):
        if any(_item_estates(i) & ids for i in (b.items or [])):
            out.append(b)
    return out


def remove_path(p: str) -> None:
    """Separated so a failure can be simulated in tests."""
    path = Path(p)
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        path.unlink()


def remove_files(paths: list[str]) -> list[dict]:
    errors = []
    for p in paths:
        try:
            remove_path(p)
        except OSError as e:
            errors.append({"path": p, "error": type(e).__name__})
    return errors


# ── guards ────────────────────────────────────────────────────────────────
def blockers(db: Session, actor: User, sel: Selection, own_org_ack: bool, for_archive: bool = False) -> list[str]:
    out = []
    tids = sel.tenant_ids
    if tids:
        left = (db.query(User).filter(User.role == UserRole.SUPERADMIN, User.is_active.is_(True))
                .filter((User.tenant_id.is_(None)) | (User.tenant_id.notin_(tids)))
                .join(Tenant, Tenant.id == User.tenant_id, isouter=True)
                .filter(Tenant.archived_at.is_(None)).count())
        if left == 0:
            out.append("This would remove or lock out the last active superadmin. Add another superadmin in a different organisation first.")
        if actor.tenant_id in tids and not own_org_ack:
            out.append("The selection includes your own organisation. Tick the separate acknowledgement to include it.")
    if not for_archive:
        busy = []
        if tids:
            busy += [b.id for b in db.query(VmUploadBatch).filter(VmUploadBatch.tenant_id.in_(tids),
                                                                  VmUploadBatch.status.in_(ACTIVE_BATCH))]
            busy += [u.id for u in db.query(ScanUpload).filter(ScanUpload.tenant_id.in_(tids),
                                                               ScanUpload.status.in_(ACTIVE_SCAN))]
        if sel.estates:
            busy += [b.id for b in db.query(VmUploadBatch).filter(
                VmUploadBatch.tenant_id.in_({e.tenant_id for e in sel.estates}), VmUploadBatch.status.in_(ACTIVE_BATCH))]
        if busy:
            out.append(f"{len(busy)} upload(s) are being received, parsed or saved for this selection. Wait for them to finish, then preview again.")
    return out


def confirm_phrase(sel: Selection) -> str:
    if sel.size == 1:
        return sel.tenants[0].name if sel.tenants else sel.estates[0].name
    return BULK_PHRASE


# ── preview token ─────────────────────────────────────────────────────────
def _sign(actor_id: str, sel: Selection, counts: dict, exp: int) -> str:
    body = json.dumps({"a": actor_id, "t": sel.tenant_ids, "e": sel.estate_ids, "c": counts["tables"],
                       "f": counts["files"], "x": exp}, sort_keys=True)
    key = hashlib.sha256(("org-admin-preview:" + get_settings().JWT_SECRET).encode()).digest()
    return f"{exp}.{hmac.new(key, body.encode(), hashlib.sha256).hexdigest()}"


def issue_token(actor_id: str, sel: Selection, counts: dict) -> tuple[str, int]:
    exp = int(time.time()) + TOKEN_TTL
    return _sign(actor_id, sel, counts, exp), exp


def check_token(token: str, actor_id: str, sel: Selection, counts: dict) -> Optional[str]:
    try:
        exp = int((token or "").split(".", 1)[0])
    except ValueError:
        return "Preview the deletion first."
    if exp < time.time():
        return "The preview has expired. Preview the deletion again."
    if not hmac.compare_digest(token, _sign(actor_id, sel, counts, exp)):
        return "The data changed since the preview, or the selection differs. Preview the deletion again."
    return None


# ── backup ────────────────────────────────────────────────────────────────
def _libpq_url(url: str) -> str:
    return url.replace("postgresql+psycopg2://", "postgresql://").replace("postgresql+psycopg://", "postgresql://")


def _dump_database(command, database_url, path):
    """Keep the database password out of the process argument list."""
    try:
        params = parse_dsn(_libpq_url(database_url))
    except Exception:
        raise RuntimeError("Invalid backup database connection configuration") from None
    password = params.pop("password", None)
    if password and any(char in password for char in "\r\n"):
        raise RuntimeError("Backup database password contains an unsupported character")
    env = {"PATH": os.defpath}
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, prefix=".backup-pgpass-") as auth:
        if password:
            escaped = password.replace("\\", "\\\\").replace(":", "\\:")
            auth.write(f"*:*:*:*:{escaped}\n")
            auth.flush()
            env["PGPASSFILE"] = auth.name
        return subprocess.run(
            [command, "-w", "-Fc", "-f", str(path), f"--dbname={make_dsn(**params)}"],
            env=env, capture_output=True, text=True, timeout=900,
        )


def create_verified_backup(db: Session) -> dict:
    """Full custom-format dump in BACKUP_DIR (mode 600), verified with pg_restore
    --list against the number of public tables. Raises RuntimeError on any problem."""
    s = get_settings()
    pg_dump = shutil.which("pg_dump") or "/usr/lib/postgresql/16/bin/pg_dump"
    pg_restore = shutil.which("pg_restore") or "/usr/lib/postgresql/16/bin/pg_restore"
    os.makedirs(s.BACKUP_DIR, mode=0o700, exist_ok=True)
    path = Path(s.BACKUP_DIR) / f"pre_org_delete_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}_{os.urandom(3).hex()}.dump"
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        r = _dump_database(pg_dump, s.DATABASE_URL, path)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"pg_dump could not run ({type(e).__name__})") from None
    if r.returncode != 0 or not path.exists() or path.stat().st_size == 0:
        raise RuntimeError("pg_dump failed")
    lst = subprocess.run([pg_restore, "--list", str(path)], capture_output=True, text=True, timeout=300)
    n = sum(1 for line in lst.stdout.splitlines() if " TABLE DATA " in line)
    want = db.execute(text("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")).scalar()
    if lst.returncode != 0 or not want or n < want:
        raise RuntimeError(f"backup verification failed ({n} of {want} tables)")
    # Decode the entire archive and discard the resulting SQL. No database
    # connection is made, and a corrupt data member fails the verification.
    try:
        decoded = subprocess.run([pg_restore, "--exit-on-error", "--file=/dev/null", str(path)],
                                 capture_output=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError("Backup archive decoding failed") from None
    if decoded.returncode:
        raise RuntimeError("Backup archive decoding failed")
    os.chmod(path, 0o600)
    with path.open("rb") as archive:
        checksum = hashlib.file_digest(archive, "sha256").hexdigest()
        os.fsync(archive.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return {"path": str(path), "tables": n, "bytes": path.stat().st_size, "sha256": checksum}


# ── audit ─────────────────────────────────────────────────────────────────
def audit(db: Session, actor: User, action: str, outcome: str, targets: dict, counts: Optional[dict] = None,
          detail: Optional[dict] = None) -> AdminAuditLog:
    row = AdminAuditLog(actor_id=actor.id, actor_email=actor.email, action=action, outcome=outcome,
                        targets=targets, counts=counts or {}, detail=detail or {})
    db.add(row)
    return row


# ── operations ────────────────────────────────────────────────────────────
def archive(db: Session, actor: User, sel: Selection, restore: bool) -> dict:
    now = datetime.now(timezone.utc)
    changed = {"tenants": 0, "estates": 0}
    for t in sel.tenants:
        if restore and t.archived_at is not None:
            t.archived_at, t.archived_by = None, None
            changed["tenants"] += 1
        elif not restore and t.archived_at is None:
            t.archived_at, t.archived_by = now, actor.id
            changed["tenants"] += 1
    for e in sel.estates:
        if restore and e.archived_at is not None:
            e.archived_at, e.archived_by, e.is_active = None, None, True
            changed["estates"] += 1
        elif not restore and e.archived_at is None:
            e.archived_at, e.archived_by, e.is_active = now, actor.id, False
            changed["estates"] += 1
    return changed


def delete(db: Session, sel: Selection) -> dict:
    """Runs the plan in the caller's transaction (no commit here)."""
    for eid in sel.estate_ids:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext('vm_derived:' || :e))"), {"e": eid})
    for b in _batches_for_estates(db, sel):          # previews that would save into a deleted estate
        b.status = "cancelled"
    db.flush()
    deleted: dict = {}
    for s in plan(sel):
        if s.kind == "nullify":
            db.execute(text(f"UPDATE {s.table} SET {s.column} = NULL WHERE {s.where}"), _params(sel))
            continue
        n = db.execute(text(f"DELETE FROM {s.table} WHERE {s.where}"), _params(sel)).rowcount or 0
        deleted[s.table] = deleted.get(s.table, 0) + n
    return {k: v for k, v in sorted(deleted.items()) if v}
