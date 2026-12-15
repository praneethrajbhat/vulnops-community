"""Weekly Tenable + Scan health uploads (spec section 4, 3.2)."""
import hashlib
import os
import re
import shutil
import uuid
from datetime import date
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel

from app.config import get_settings
from app.models.vm import VmUpload, VmUploadBatch
from app.services.vm import analysis, ingest
from app.services.vm.scope import VmCtx, vm_context

router = APIRouter(prefix="/uploads", tags=["Vulnerability Manager"])

MAX_FILES = 20
METRICS_WEEKS = 8   # derived metrics window; see docs (proxy timeout)
_CHUNK = 4 * 1024 * 1024
MAX_CHUNK = 16 * 1024 * 1024        # one request; far below the proxy's 100 MB body limit
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _batch_out(b: VmUploadBatch, ctx: VmCtx) -> dict:
    codes = {e.id: e.code for e in ctx.estates}
    items = []
    for i, it in enumerate(b.items or []):
        it = {k: v for k, v in it.items() if k not in ("path", "staging")}
        if "chosen_estate_id" in it:
            it["chosen_estate_code"] = codes.get(it["chosen_estate_id"])
        it["index"] = i
        items.append(it)
    return {"id": b.id, "kind": b.kind, "week_ending": b.week_ending, "status": b.status, "items": items,
            "result": b.result or {}}


def _get_batch(ctx: VmCtx, batch_id: str) -> VmUploadBatch:
    b = ctx.db.query(VmUploadBatch).filter(VmUploadBatch.id == batch_id,
                                           VmUploadBatch.tenant_id == ctx.tenant_id).first()
    estate_ids = {estate.id for estate in ctx.estates}
    if b is None or any(
        item.get("provider_source") and item.get("chosen_estate_id") not in estate_ids
        for item in (b.items or [])
    ):
        raise HTTPException(404, "Upload batch not found")
    return b


async def _store_file(f: UploadFile, d: Path, i: int, limit: int) -> dict:
    """Stream one uploaded CSV into the batch's private staging dir."""
    name = os.path.basename(f.filename or f"file{i}.csv")[:255]
    if not name.lower().endswith(".csv"):
        raise HTTPException(422, f"{name}: only .csv Tenable exports are accepted")
    path = d / f"{i}.csv"
    size = 0
    try:
        with open(path, "wb") as out:
            while chunk := await f.read(_CHUNK):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"{name}: larger than {limit // (1024 * 1024)} MB")
                out.write(chunk)
    except HTTPException:
        path.unlink(missing_ok=True)
        raise
    return {"file_name": name, "path": str(path), "size": size, "status": "waiting"}


@router.post("/batches/open", status_code=201)
def open_batch(week_ending: date = Form(...), kind: str = Form("weekly"), ctx: VmCtx = Depends(vm_context)):
    """Start a batch whose files are sent one request each (keeps every request
    under the reverse proxy's body-size limit), then call /parse."""
    if kind not in ("weekly", "scan_health"):
        raise HTTPException(422, "kind must be weekly or scan_health")
    if not ctx.writable:
        raise HTTPException(403, "You have read-only access")
    _check_open_batches(ctx)
    _staging_room(ctx)
    batch = VmUploadBatch(tenant_id=ctx.tenant_id, kind=kind, week_ending=week_ending, status="receiving",
                          created_by=ctx.user.id, items=[])
    ctx.db.add(batch)
    ctx.db.flush()
    ingest.staging_dir(batch.id).mkdir(parents=True, exist_ok=True, mode=0o700)
    ctx.db.commit()
    return _batch_out(batch, ctx)


@router.post("/batches/{batch_id}/files", status_code=201)
async def add_batch_file(batch_id: str, file: UploadFile = File(...), ctx: VmCtx = Depends(vm_context)):
    b = _get_batch(ctx, batch_id)
    _writer(ctx, b)
    if b.status != "receiving":
        raise HTTPException(409, "This batch is no longer accepting files")
    if len(b.items or []) >= MAX_FILES:
        raise HTTPException(422, f"At most {MAX_FILES} files per batch")
    limit = min(get_settings().VM_MAX_UPLOAD_BYTES, _staging_room(ctx))
    item = await _store_file(file, ingest.staging_dir(b.id), len(b.items or []), limit)
    b.items = list(b.items or []) + [item]
    ctx.db.commit()
    return _batch_out(b, ctx)


# ── chunked upload (files larger than the proxy's per-request limit) ─────────
class ChunkedStart(BaseModel):
    file_name: str
    size: int
    chunk_size: int


OPEN_BATCH = ("receiving", "parsing", "preview", "error", "save_error", "saving")


def _staged_bytes(ctx: VmCtx) -> int:
    """Bytes declared or stored by the organisation's unfinished batches."""
    total = 0
    for (items,) in ctx.db.query(VmUploadBatch.items).filter(VmUploadBatch.tenant_id == ctx.tenant_id,
                                                             VmUploadBatch.status.in_(OPEN_BATCH)):
        total += sum(int((i or {}).get("size") or 0) for i in (items or []))
    return total


def _staging_room(ctx: VmCtx) -> int:
    """Bytes the organisation may still stage (aggregate quota across open batches)."""
    room = get_settings().VM_STAGING_QUOTA_BYTES - _staged_bytes(ctx)
    if room <= 0:
        raise HTTPException(413, "Too much upload data is waiting to be saved; save or cancel open uploads first")
    return room


def _check_open_batches(ctx: VmCtx) -> None:
    n = ctx.db.query(VmUploadBatch).filter(VmUploadBatch.tenant_id == ctx.tenant_id,
                                           VmUploadBatch.status.in_(OPEN_BATCH)).count()
    if n >= get_settings().VM_MAX_OPEN_BATCHES:
        raise HTTPException(429, "Too many uploads are open; save or cancel some first")


def _writer(ctx: VmCtx, b: VmUploadBatch):
    """Only the user who opened the batch (or an admin) may add to it."""
    if not ctx.writable or (b.created_by != ctx.user.id and not ctx.admin):
        raise HTTPException(404, "Upload batch not found")


def _chunk_dir(b: VmUploadBatch, index: int) -> Path:
    return ingest.staging_dir(b.id) / f"{index}.chunks"


def _item(b: VmUploadBatch, index: int) -> dict:
    items = b.items or []
    if index < 0 or index >= len(items):
        raise HTTPException(404, "File not found in this batch")
    return items[index]


def _received(b: VmUploadBatch, index: int) -> list:
    d = _chunk_dir(b, index)
    if not d.is_dir():
        return []
    return sorted(int(p.name) for p in d.iterdir() if p.name.isdigit())


@router.post("/batches/{batch_id}/chunked", status_code=201)
def start_chunked_file(batch_id: str, body: ChunkedStart, ctx: VmCtx = Depends(vm_context)):
    """Declare one file that will arrive in numbered chunks (each one request)."""
    b = ctx.db.query(VmUploadBatch).filter(VmUploadBatch.id == batch_id, VmUploadBatch.tenant_id == ctx.tenant_id
                                           ).with_for_update().first()
    if b is None:
        raise HTTPException(404, "Upload batch not found")
    _writer(ctx, b)
    if b.status != "receiving":
        raise HTTPException(409, "This batch is no longer accepting files")
    if len(b.items or []) >= MAX_FILES:
        raise HTTPException(422, f"At most {MAX_FILES} files per batch")
    name = os.path.basename(body.file_name or "")[:255]
    if not name.lower().endswith(".csv"):
        raise HTTPException(422, f"{name or 'file'}: only .csv Tenable exports are accepted")
    limit = get_settings().VM_MAX_UPLOAD_BYTES
    if body.size <= 0 or body.size > limit:
        raise HTTPException(413, f"{name}: larger than {limit // (1024 * 1024)} MB" if body.size > 0 else "Empty file")
    if body.size > _staging_room(ctx):
        raise HTTPException(413, "Too much upload data is waiting to be saved; save or cancel open uploads first")
    if not (1024 * 1024 <= body.chunk_size <= MAX_CHUNK):
        raise HTTPException(422, f"chunk_size must be between 1 MiB and {MAX_CHUNK // (1024 * 1024)} MiB")
    index = len(b.items or [])
    chunks = -(-body.size // body.chunk_size)
    item = {"file_name": name, "path": str(ingest.staging_dir(b.id) / f"{index}.csv"), "size": body.size,
            "chunk_size": body.chunk_size, "chunks": chunks, "status": "receiving"}
    _chunk_dir(b, index).mkdir(parents=True, exist_ok=True, mode=0o700)
    b.items = list(b.items or []) + [item]
    ctx.db.commit()
    return {"index": index, "chunks": chunks, "chunk_size": body.chunk_size, "received": []}


@router.get("/batches/{batch_id}/chunked/{index}")
def chunked_status(batch_id: str, index: int, ctx: VmCtx = Depends(vm_context)):
    """Which chunks have arrived, so an interrupted upload can resume."""
    b = _get_batch(ctx, batch_id)
    it = _item(b, index)
    return {"index": index, "file_name": it["file_name"], "size": it["size"], "chunks": it.get("chunks"),
            "chunk_size": it.get("chunk_size"), "status": it["status"], "received": _received(b, index)}


@router.put("/batches/{batch_id}/chunked/{index}/{n}", status_code=204)
async def put_chunk(batch_id: str, index: int, n: int, request: Request,
                    x_chunk_sha256: str = Header(...), ctx: VmCtx = Depends(vm_context)):
    """One chunk, raw bytes. Re-sending a chunk replaces it (safe retry)."""
    b = _get_batch(ctx, batch_id)
    _writer(ctx, b)
    it = _item(b, index)
    if b.status != "receiving" or it["status"] != "receiving":
        raise HTTPException(409, "This file is not receiving chunks")
    if n < 0 or n >= it["chunks"]:
        raise HTTPException(422, "Chunk number out of range")
    expected = it["chunk_size"] if n < it["chunks"] - 1 else it["size"] - it["chunk_size"] * (it["chunks"] - 1)
    digest = x_chunk_sha256.strip().lower()
    if not _HEX64.match(digest):
        raise HTTPException(422, "X-Chunk-SHA256 must be a hex SHA-256")
    d = _chunk_dir(b, index)
    tmp = d / f".{n}.{uuid.uuid4().hex}"
    h, size = hashlib.sha256(), 0
    try:
        with open(tmp, "wb") as out:
            async for part in request.stream():
                size += len(part)
                if size > expected:
                    raise HTTPException(413, "Chunk larger than declared")
                h.update(part)
                out.write(part)
        if size != expected:
            raise HTTPException(422, f"Chunk {n} is {size} bytes; expected {expected}")
        if h.hexdigest() != digest:
            raise HTTPException(422, f"Chunk {n} failed its integrity check; send it again")
        os.replace(tmp, d / str(n))
    finally:
        tmp.unlink(missing_ok=True)
    return None


@router.post("/batches/{batch_id}/chunked/{index}/complete")
def complete_chunked_file(batch_id: str, index: int, body: dict, ctx: VmCtx = Depends(vm_context)):
    """Assemble the chunks in order into the staged CSV. `file_digest` is the
    SHA-256 of the concatenated per-chunk hex digests, in chunk order."""
    b = ctx.db.query(VmUploadBatch).filter(VmUploadBatch.id == batch_id, VmUploadBatch.tenant_id == ctx.tenant_id
                                           ).with_for_update().first()
    if b is None:
        raise HTTPException(404, "Upload batch not found")
    _writer(ctx, b)
    it = dict(_item(b, index))
    if it["status"] != "receiving":
        raise HTTPException(409, "This file is already complete")
    missing = sorted(set(range(it["chunks"])) - set(_received(b, index)))
    if missing:
        raise HTTPException(409, f"{len(missing)} chunk(s) missing, first is {missing[0]}")
    d, dest = _chunk_dir(b, index), Path(it["path"])
    tmp = dest.with_suffix(".assembling")
    outer, size = hashlib.sha256(), 0
    try:
        with open(tmp, "wb") as out:
            for n in range(it["chunks"]):
                h = hashlib.sha256()
                with open(d / str(n), "rb") as f:
                    while buf := f.read(_CHUNK):
                        h.update(buf)
                        out.write(buf)
                        size += len(buf)
                outer.update(h.hexdigest().encode())
        if size != it["size"] or outer.hexdigest() != str(body.get("file_digest", "")).lower():
            raise HTTPException(422, f"{it['file_name']}: the assembled file does not match what was sent; upload it again")
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)
    shutil.rmtree(d, ignore_errors=True)
    it.update(status="waiting")
    for k in ("chunks", "chunk_size"):
        it.pop(k, None)
    items = list(b.items)
    items[index] = it
    b.items = items
    ctx.log("upload_batch", b.id, f"Received {it['file_name']} ({size} bytes) in chunks")
    ctx.db.commit()
    return _batch_out(b, ctx)


@router.post("/batches/{batch_id}/parse", status_code=202)
def parse_received_batch(batch_id: str, ctx: VmCtx = Depends(vm_context)):
    from app.tasks.vm_tasks import parse_batch

    b = _get_batch(ctx, batch_id)
    _writer(ctx, b)
    if b.status != "receiving":
        raise HTTPException(409, "Batch is not receiving files")
    if not b.items:
        raise HTTPException(422, "Add at least one file first")
    if any(i.get("status") == "receiving" for i in b.items):
        raise HTTPException(409, "A file is still being uploaded")
    b.status = "parsing"
    ctx.log("upload_batch", b.id, f"Uploaded {len(b.items)} {b.kind} file(s) for {b.week_ending}")
    ctx.db.commit()
    parse_batch.delay(b.id)
    ctx.db.refresh(b)
    return _batch_out(b, ctx)


@router.post("/batches", status_code=202)
async def create_batch(
    files: List[UploadFile] = File(...),
    week_ending: date = Form(...),
    kind: str = Form("weekly"),
    ctx: VmCtx = Depends(vm_context),
):
    """Receive files (streamed to the private staging dir) and queue parsing."""
    if kind not in ("weekly", "scan_health"):
        raise HTTPException(422, "kind must be weekly or scan_health")
    if not ctx.writable:
        raise HTTPException(403, "You have read-only access")
    if not files or len(files) > MAX_FILES:
        raise HTTPException(422, f"Provide between 1 and {MAX_FILES} files")
    _check_open_batches(ctx)
    room = _staging_room(ctx)
    from app.tasks.vm_tasks import parse_batch

    batch = VmUploadBatch(tenant_id=ctx.tenant_id, kind=kind, week_ending=week_ending, status="parsing",
                          created_by=ctx.user.id)
    ctx.db.add(batch)
    ctx.db.flush()
    d = ingest.staging_dir(batch.id)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    limit = get_settings().VM_MAX_UPLOAD_BYTES
    items = []
    try:
        for i, f in enumerate(files):
            if room <= 0:
                raise HTTPException(413, "Too much upload data is waiting to be saved; save or cancel open uploads first")
            items.append(await _store_file(f, d, i, min(limit, room)))
            room -= int(items[-1].get("size") or 0)
    except HTTPException:
        ingest.discard_batch_files(batch.id)
        ctx.db.rollback()
        raise
    batch.items = items
    ctx.log("upload_batch", batch.id, f"Uploaded {len(items)} {kind} file(s) for {week_ending}")
    ctx.db.commit()
    parse_batch.delay(batch.id)
    return _batch_out(batch, ctx)


@router.get("/batches/{batch_id}")
def get_batch(batch_id: str, ctx: VmCtx = Depends(vm_context)):
    return _batch_out(_get_batch(ctx, batch_id), ctx)


class ItemUpdate(BaseModel):
    chosen_estate_id: Optional[str] = None
    confirm_override: Optional[bool] = None
    confirm_no_open: Optional[bool] = None
    skip: Optional[bool] = None


@router.patch("/batches/{batch_id}/items/{index}")
def update_item(batch_id: str, index: int, body: ItemUpdate, ctx: VmCtx = Depends(vm_context)):
    b = _get_batch(ctx, batch_id)
    _writer(ctx, b)
    if b.kind != "weekly" or b.status != "preview":
        raise HTTPException(409, "Batch is not awaiting review")
    items = list(b.items)
    if not 0 <= index < len(items) or items[index].get("status") == "error":
        raise HTTPException(404, "Item not found")
    it = dict(items[index])
    data = body.model_dump(exclude_unset=True)
    if "chosen_estate_id" in data and data["chosen_estate_id"] is not None:
        if it.get("provider_source") or it.get("by_tag") or it.get("status") == "split":
            raise HTTPException(409, "The estate comes from the AssetOwner tags and cannot be changed")
        ctx.by_id(data["chosen_estate_id"], write=True)
    it.update(data)
    items[index] = it
    if "skip" in data:
        # removing a parent removes its children; removing either pairing partner removes both
        linked = {it.get("paired_with"), it.get("paired_into")} - {None}
        for j, other in enumerate(items):
            if (it.get("status") == "split" and other.get("parent") == it.get("key")) or other.get("key") in linked:
                items[j] = {**other, "skip": data["skip"]}
    items = ingest.pair_and_evaluate(ctx.db, [dict(x) for x in items], b.week_ending, {e.id: e for e in ctx.estates})
    b.items = items
    ctx.db.commit()
    return _batch_out(b, ctx)


@router.post("/batches/{batch_id}/commit", status_code=202)
def commit_batch(batch_id: str, ctx: VmCtx = Depends(vm_context)):
    """Check blockers now, then save in the background (Celery): large weekly
    exports take longer than the proxy timeout. Poll the batch for the result."""
    from app.tasks.vm_tasks import save_batch_task

    b = _get_batch(ctx, batch_id)
    _writer(ctx, b)
    if b.status != "preview":
        raise HTTPException(409, "Batch is not awaiting review")
    if b.kind == "weekly":
        by_id = {e.id: e for e in ctx.estates}
        items = ingest.pair_and_evaluate(ctx.db, [dict(it) for it in b.items], b.week_ending, by_id)
        b.items = items
        blocked = [it["file_name"] for it in items if it.get("status") == "blocked" and not it.get("skip")]
        if blocked:
            ctx.db.commit()
            raise HTTPException(422, f"Resolve blockers first: {', '.join(blocked)}")
        for it in items:
            if it.get("status") == "ready" and not it.get("skip"):
                ctx.by_id(it["chosen_estate_id"], write=True)
    b.status, b.committed_by, b.result = "saving", ctx.user.id, {}
    ctx.db.commit()
    save_batch_task.delay(b.id)
    ctx.db.refresh(b)
    return {"status": b.status, **(b.result or {})}


@router.delete("/batches/{batch_id}")
def cancel_batch(batch_id: str, ctx: VmCtx = Depends(vm_context)):
    b = _get_batch(ctx, batch_id)
    _writer(ctx, b)
    if b.status == "saved":
        raise HTTPException(409, "Already saved; use undo instead")
    if b.status in ("parsing", "saving"):
        raise HTTPException(409, "The batch is being processed; try again when it finishes")
    ingest.discard_batch_files(b.id)
    b.status = "cancelled"
    ctx.db.commit()
    return {"status": "cancelled"}


def _upload_out(u: VmUpload, codes: dict) -> dict:
    return {"id": u.id, "estate_id": u.estate_id, "estate_code": codes.get(u.estate_id), "kind": u.kind,
            "week_ending": u.week_ending, "file_name": u.file_name, "is_current": u.is_current,
            "replaces_upload_id": u.replaces_upload_id, "uploaded_at": u.created_at, "counts": u.counts,
            "warnings": u.warnings}


@router.get("")
def list_uploads(estates: Optional[str] = Query(None), kind: str = Query("weekly"),
                 ctx: VmCtx = Depends(vm_context)):
    """Upload history (spec 4.8): saved uploads with open / fixed-since-previous."""
    sel = ctx.select(estates)
    codes = {e.id: e.code for e in sel}
    ups = (ctx.db.query(VmUpload).filter(VmUpload.estate_id.in_([e.id for e in sel]), VmUpload.kind == kind,
                                         VmUpload.is_current.is_(True))
           .order_by(VmUpload.week_ending.desc(), VmUpload.created_at.desc()).all())
    out = [_upload_out(u, codes) for u in ups]
    if kind == "weekly" and sel:
        # Stored per-upload figures (every upload); an estate never computed yet is
        # calculated live for the most recent METRICS_WEEKS only.
        from datetime import timedelta

        from app.services.vm import derived
        anchor = analysis.anchor_week(ctx.db, sel)
        since = anchor - timedelta(weeks=METRICS_WEEKS) if anchor else None
        hist = derived.history(ctx.db, ctx, sel, None, since)
        points = {p["upload_id"]: p for h in hist.values() for p in h["points"]}
        for o in out:
            p = points.get(o["id"], {})
            o["metrics"] = {k: p.get(k) for k in ("open", "high_priority", "by_class", "fixed", "new", "accepted", "scheduled")}
    return out


@router.post("/{upload_id}/undo")
def undo(upload_id: str, ctx: VmCtx = Depends(vm_context)):
    u = ctx.db.query(VmUpload).filter(VmUpload.id == upload_id, VmUpload.tenant_id == ctx.tenant_id,
                                      VmUpload.is_current.is_(True)).first()
    if u is None:
        raise HTTPException(404, "Upload not found")
    estate = ctx.by_id(u.estate_id, write=True)
    msg = f"Undid {estate.code} {u.week_ending} ({u.file_name})" + (
        "; previous version restored" if u.replaces_upload_id else "; date removed")
    ingest.undo_upload(ctx.db, u)
    ctx.db.flush()
    if u.kind == "weekly":
        analysis.recompute_tracker(ctx.db, ctx, estate)
    ctx.log("vm_upload", upload_id, msg)
    ctx.db.commit()
    return {"message": msg}


class UndoLatestIn(BaseModel):
    estates: Optional[str] = None
    kind: str = "weekly"


@router.post("/undo-latest")
def undo_latest(body: UndoLatestIn, ctx: VmCtx = Depends(vm_context)):
    """'Undo all tenants to last week' (spec 4.8): undo each selected estate's
    most recent upload (restoring the replaced version, or removing the date)."""
    if body.kind not in ("weekly", "scan_health"):
        raise HTTPException(422, "kind must be weekly or scan_health")
    done = []
    for e in ctx.select(body.estates):
        if e.id not in ctx.writable:
            continue
        u = (ctx.db.query(VmUpload).filter(VmUpload.estate_id == e.id, VmUpload.kind == body.kind,
                                           VmUpload.is_current.is_(True))
             .order_by(VmUpload.week_ending.desc(), VmUpload.created_at.desc()).first())
        if u is None:
            continue
        msg = f"Undid {e.code} {u.week_ending} ({u.file_name})" + (
            "; previous version restored" if u.replaces_upload_id else "; date removed")
        ingest.undo_upload(ctx.db, u)
        ctx.db.flush()
        if body.kind == "weekly":
            analysis.recompute_tracker(ctx.db, ctx, e)
        ctx.log("vm_upload", u.id, msg)
        done.append(msg)
    ctx.db.commit()
    return {"undone": done}


class BulkDelete(BaseModel):
    ids: List[str]
    confirm_token: Optional[str] = None


@router.post("/retention/preview")
def retention_preview(body: BulkDelete, ctx: VmCtx = Depends(vm_context)):
    """Step 1 (admin): what would be deleted, what is blocked, which fix events
    are preserved; returns the token step 2 needs (Addendum 1 §5)."""
    from app.services.vm import retention
    ctx.require_admin()
    p = retention.preview(ctx, body.ids[:500])
    p.pop("_impact", None)
    return p


@router.post("/delete")
def delete_uploads(body: BulkDelete, ctx: VmCtx = Depends(vm_context)):
    """Step 2 (admin): delete exactly the previewed uploads (token required);
    fix events that would change are pinned first; each deletion is logged."""
    from app.services.vm import retention
    ctx.require_admin()
    return retention.delete(ctx, body.ids[:500], body.confirm_token)


@router.get("/retention-candidates")
def retention_candidates(estates: Optional[str] = Query(None), kind: str = Query("weekly"),
                         ctx: VmCtx = Depends(vm_context)):
    """Tick all but each week's latest (spec 4.8). Read-only selection."""
    sel = ctx.select(estates)
    ups = ctx.db.query(VmUpload).filter(VmUpload.estate_id.in_([e.id for e in sel]), VmUpload.kind == kind,
                                        VmUpload.is_current.is_(True)).all()
    return {"ids": ingest.retention_candidates(ups)}
