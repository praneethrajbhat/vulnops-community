"""Scan health dashboards (spec 6.9, 8.2) and inventory / server lookup (3.3, 3.4, 8.2)."""
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from sqlalchemy import or_

from app.models.vm import (InventoryItem, InventorySource, ScanHealthDevice, ServerNote, VmAsset, VmUpload)
from app.services.vm import analysis, asset_metadata, inventory_import, scan_health
from app.services.vm.scope import VmCtx, vm_context
from app.services.vm.tenable_csv import device_key, is_ip

router = APIRouter(tags=["Vulnerability Manager"])
MAX_INVENTORY_BYTES = 50 * 1024 * 1024
HT = {"S": "Server", "D": "Desktop", "O": "Other"}


# ── scan health ───────────────────────────────────────────────────────────
def _no_result(ctx: VmCtx, estate, sh_upload, devices) -> list:
    """Assets in the estate's latest weekly upload but absent from the
    scan-health export. Healthy ('likely the agent') when the weekly export
    shows an authenticated scan within 14 days."""
    weekly = analysis.latest_by_estate(analysis.current_uploads(ctx.db, [estate.id])).get(estate.id)
    if weekly is None:
        return []
    have = {d.tenable_asset_id for d in devices} | {d.short_key for d in devices}
    corrections = asset_metadata.overrides(ctx.db, ctx.tenant_id, [estate.id])
    out = []
    for a in ctx.db.query(VmAsset).filter(VmAsset.estate_id == estate.id, VmAsset.last_upload_id == weekly.id,
                                          VmAsset.tenant_id == ctx.tenant_id):
        if a.tenable_asset_id in have or a.short_key in have:
            continue
        recent = a.last_auth_scan and (sh_upload.week_ending - a.last_auth_scan).days <= scan_health.WINDOW
        correction = corrections.get(a.id)
        out.append({"host": correction.display_name if correction and correction.display_name else a.name,
                    "short_key": a.short_key, "ipv4": a.ipv4, "fqdn": a.fqdn,
                    "host_type": asset_metadata.host_type(a.os, a.host_type, correction, raw=ctx.rules_raw),
                    "os": a.os, "last_auth": a.last_auth_scan, "last_cred_seen": None,
                    "status": scan_health.HEALTHY if recent else scan_health.NO_RESULT,
                    "reasons": {"note": "Not in the scan health export" + ("; likely the agent" if recent else "")},
                    "source": "weekly upload"})
    return out


def _excluded_keys(ctx: VmCtx, estate_id: str) -> set:
    from app.models.vm import DeviceExclusion
    return {x.device_key for x in ctx.db.query(DeviceExclusion).filter(
        DeviceExclusion.estate_id == estate_id, DeviceExclusion.kind.in_(["decommissioned", "keep_out"]))}


def _estate_devices(ctx: VmCtx, estate, upload) -> list:
    devs = ctx.db.query(ScanHealthDevice).filter(ScanHealthDevice.upload_id == upload.id,
                                                ScanHealthDevice.tenant_id == ctx.tenant_id,
                                                ScanHealthDevice.estate_id == estate.id).all()
    excl = set() if ctx.rules_raw else _excluded_keys(ctx, estate.id)
    corrections = asset_metadata.overrides(ctx.db, ctx.tenant_id, [estate.id])
    by_source = {asset.tenable_asset_id: corrections[asset.id] for asset in ctx.db.query(VmAsset).filter(
        VmAsset.tenant_id == ctx.tenant_id, VmAsset.estate_id == estate.id, VmAsset.id.in_(corrections))}
    rows = []
    for d in devs:
        if d.short_key in excl:
            continue
        correction = by_source.get(d.tenable_asset_id)
        rows.append({"host": correction.display_name if correction and correction.display_name else d.host,
                     "short_key": d.short_key, "ipv4": d.ipv4, "fqdn": d.fqdn,
                     "host_type": asset_metadata.host_type(d.os, d.host_type, correction, raw=ctx.rules_raw),
                     "os": d.os, "last_auth": d.last_auth, "last_cred_seen": d.last_cred_seen, "status": d.status,
                     "reasons": d.reasons, "source": "scan health export"})
    rows += [r for r in _no_result(ctx, estate, upload, devs) if r["short_key"] not in excl]
    return rows


@router.get("/scan-health")
def scan_health_dashboard(estates: Optional[str] = Query(None), host_type: Optional[str] = Query(None),
                          ctx: VmCtx = Depends(vm_context)):
    sel = ctx.select(estates)
    ups = analysis.current_uploads(ctx.db, [e.id for e in sel], kind="scan_health")
    by_estate = defaultdict(list)
    for u in ups:
        by_estate[u.estate_id].append(u)
    cards, total_not_properly = [], 0
    weeks = defaultdict(Counter)
    for e in sel:
        hist = by_estate.get(e.id, [])
        if not hist:
            cards.append({"code": e.code, "name": e.name, "color": e.color, "as_at": None})
            continue
        latest = hist[-1]
        devices = [d for d in _estate_devices(ctx, e, latest) if host_type not in ("S", "D", "O") or d["host_type"] == host_type]
        counts = Counter(d["status"] for d in devices)
        total = len(devices)
        healthy = counts[scan_health.HEALTHY]
        card = {"code": e.code, "name": e.name, "color": e.color, "as_at": latest.week_ending, "upload_id": latest.id,
                "devices": total, "counts": dict(counts),
                "pct_healthy": round(100 * healthy / total, 1) if total else None,
                "not_properly": sum(counts[s] for s in scan_health.NOT_PROPERLY)}
        total_not_properly += card["not_properly"]
        if len(hist) > 1:
            prev = {d["short_key"]: d["status"] for d in _estate_devices(ctx, e, hist[-2])}
            cur = {d["short_key"]: d["status"] for d in devices}
            card["newly_failing"] = sum(1 for k, s in cur.items() if s in scan_health.NOT_PROPERLY
                                        and prev.get(k) not in scan_health.NOT_PROPERLY)
            card["recovered"] = sum(1 for k, s in cur.items() if s == scan_health.HEALTHY
                                    and prev.get(k) in scan_health.NOT_PROPERLY)
        else:
            card["first_week"] = True
        cards.append(card)
        for u in hist[-8:]:
            ds = [d for d in (devices if u is latest else _estate_devices(ctx, e, u))
                  if host_type not in ("S", "D", "O") or d["host_type"] == host_type]
            c = Counter(d["status"] for d in ds)
            weeks[u.week_ending]["devices"] += len(ds)
            weeks[u.week_ending]["healthy"] += c[scan_health.HEALTHY]
            weeks[u.week_ending]["not_properly"] += sum(c[s] for s in scan_health.NOT_PROPERLY)
    trend = [{"week": w, **dict(c), "pct_healthy": round(100 * c["healthy"] / c["devices"], 1) if c["devices"] else None}
             for w, c in sorted(weeks.items())][-8:]
    return {"not_properly_scanned": total_not_properly, "cards": cards, "trend": trend,
            "statuses": scan_health.STATUSES + [scan_health.NO_RESULT]}


@router.get("/scan-health/devices")
def scan_health_devices(estates: Optional[str] = Query(None), host_type: Optional[str] = None,
                        status: Optional[str] = None, q: Optional[str] = None, ctx: VmCtx = Depends(vm_context)):
    sel = ctx.select(estates)
    latest = analysis.latest_by_estate(analysis.current_uploads(ctx.db, [e.id for e in sel], kind="scan_health"))
    out = []
    for e in sel:
        u = latest.get(e.id)
        if u is None:
            continue
        owners = _inventory_index(ctx, e.id)
        for d in _estate_devices(ctx, e, u):
            if host_type in ("S", "D", "O") and d["host_type"] != host_type:
                continue
            if status and d["status"] != status:
                continue
            if q and q.lower() not in f"{d['host']} {d['ipv4'] or ''} {d['fqdn'] or ''}".lower():
                continue
            inv = owners.get(d["short_key"], {})
            why = "; ".join(v for v in (d["reasons"] or {}).values())
            out.append({**d, "estate_code": e.code, "host_type": HT.get(d["host_type"]), "why": why,
                        "msl_role": inv.get("role"), "msl_service": inv.get("service"), "msl_owner": inv.get("owner")})
    return {"devices": out}


# ── inventory ─────────────────────────────────────────────────────────────
@router.get("/scan-health/intune")
def intune_comparison(response: Response, estates: Optional[str] = Query(None), ctx: VmCtx = Depends(vm_context)):
    from app.models.vm import VmConnection, VmIntegrationJob

    selected = {estate.id: estate.code for estate in ctx.select(estates)}
    records = (ctx.db.query(VmIntegrationJob, VmConnection)
               .join(VmConnection, VmConnection.id == VmIntegrationJob.connection_id)
               .filter(VmConnection.tenant_id == ctx.tenant_id, VmConnection.provider == "intune",
                       VmConnection.enabled.is_(True), VmConnection.estate_id.in_(selected),
                       VmIntegrationJob.tenant_id == ctx.tenant_id, VmIntegrationJob.estate_id == VmConnection.estate_id,
                       VmIntegrationJob.generation == VmConnection.generation, VmIntegrationJob.status == "succeeded")
               .distinct(VmConnection.id).order_by(VmConnection.id, VmIntegrationJob.created_at.desc())
               .limit(30))
    response.headers["Cache-Control"] = "private, no-store"
    return {"comparisons": [{"id": job.id, "estate": selected[conn.estate_id], "name": conn.name,
                              "compared_at": job.updated_at, **job.result["comparison"]}
                             for job, conn in records if (job.result or {}).get("comparison")]}


def _inventory_index(ctx: VmCtx, estate_id: str) -> dict:
    src = [s.id for s in ctx.db.query(InventorySource).filter(InventorySource.tenant_id == ctx.tenant_id,
                                                              InventorySource.kind == "master",
                                                              or_(InventorySource.estate_id == estate_id,
                                                                  InventorySource.estate_id.is_(None)),
                                                              InventorySource.is_current.is_(True))
           .order_by(InventorySource.estate_id.desc().nulls_first())]
    idx = {}
    for it in ctx.db.query(InventoryItem).filter(InventoryItem.source_id.in_(src), InventoryItem.item_type == "server"):
        idx[it.short_key] = it.data
    return idx


async def _read(file: UploadFile) -> bytes:
    data = await file.read(MAX_INVENTORY_BYTES + 1)
    if len(data) > MAX_INVENTORY_BYTES:
        raise HTTPException(413, "File larger than 50 MB")
    return data


def _replace_source(ctx: VmCtx, kind: str, label: str, file_name: str, estate_id: Optional[str]) -> InventorySource:
    q = ctx.db.query(InventorySource).filter(InventorySource.tenant_id == ctx.tenant_id, InventorySource.kind == kind,
                                             InventorySource.label == label, InventorySource.estate_id == estate_id, InventorySource.is_current.is_(True))
    for old in q:
        old.is_current = False
    s = InventorySource(tenant_id=ctx.tenant_id, kind=kind, label=label, file_name=file_name[:500],
                        estate_id=estate_id, imported_by=ctx.user.id)
    ctx.db.add(s)
    ctx.db.flush()
    return s


@router.post("/inventory/import")
async def import_inventory(kind: str = Form(..., pattern="^(master|azure)$"),
                           file: UploadFile = File(...), label: Optional[str] = Form(None),
                           estate_id: Optional[str] = Form(None), dry_run: bool = Form(False),
                           ctx: VmCtx = Depends(vm_context)):
    """Check (dry_run) then save the Master Server List or Azure VM CSV."""
    ctx.require_admin()
    if estate_id:
        ctx.by_id(estate_id, write=True)
    data = await _read(file)
    try:
        if kind == "master":
            parsed = await run_in_threadpool(inventory_import.parse_master_workbook, data)
            counts = {k: len(parsed[k]) for k in ("servers", "owners", "decom", "aws")}
            counts["sheets"] = parsed["sheets_found"]
        else:
            parsed = await run_in_threadpool(inventory_import.parse_azure_csv, data)
            counts = {"servers": len(parsed)}
    except ValueError as e:
        raise HTTPException(422, str(e))
    except Exception:
        raise HTTPException(422, "The file could not be read in the expected format")
    if dry_run:
        return {"dry_run": True, "counts": counts}
    lbl = label or {"master": "Master Server List", "azure": "Azure VM inventory"}[kind]
    src = _replace_source(ctx, kind, lbl, file.filename or kind, estate_id)
    items = []
    if kind == "master":
        for r in parsed["servers"]:
            items.append(InventoryItem(tenant_id=ctx.tenant_id, source_id=src.id, item_type="server", name=r["name"],
                                       short_key=device_key(r["name"]), ip=(r.get("ip") or "")[:64] or None, data=r))
        for r in parsed["owners"]:
            items.append(InventoryItem(tenant_id=ctx.tenant_id, source_id=src.id, item_type="owner",
                                       name=r.get("service"), data=r))
        for r in parsed["decom"]:
            items.append(InventoryItem(tenant_id=ctx.tenant_id, source_id=src.id, item_type="decom", name=r["name"],
                                       short_key=device_key(r["name"]), ip=(r.get("ip") or "")[:64] or None, data=r))
        for r in parsed["aws"]:
            items.append(InventoryItem(tenant_id=ctx.tenant_id, source_id=src.id, item_type="aws", name=r.get("name"),
                                       short_key=device_key(r.get("name") or ""), ip=(r.get("private_ip") or "")[:64] or None,
                                       instance_id=(r.get("instance_id") or "")[:64] or None, data=r))
    else:
        for r in parsed:
            items.append(InventoryItem(tenant_id=ctx.tenant_id, source_id=src.id, item_type="server", name=r["name"],
                                       short_key=device_key(r["name"]), ip=r["ip"][:64] or None, data=r["data"]))
    ctx.db.add_all(items)
    src.counts = counts
    ctx.log("inventory", src.id, f"Imported {lbl} ({file.filename})", counts=counts)
    ctx.db.commit()
    return {"source_id": src.id, "counts": counts}


@router.get("/inventory/sources")
def inventory_sources(ctx: VmCtx = Depends(vm_context)):
    return [{"id": s.id, "estate_id": s.estate_id, "kind": s.kind, "label": s.label, "file_name": s.file_name, "imported_at": s.created_at,
             "counts": s.counts} for s in ctx.db.query(InventorySource).filter(
        InventorySource.tenant_id == ctx.tenant_id, InventorySource.kind.in_(("master", "azure")),
        or_(InventorySource.estate_id.is_(None), InventorySource.estate_id.in_([e.id for e in ctx.estates])),
        InventorySource.is_current.is_(True)).order_by(InventorySource.kind)]


@router.delete("/inventory/sources/{source_id}")
def remove_inventory(source_id: str, ctx: VmCtx = Depends(vm_context)):
    """Reference §14 (data-regdel): remove a server list. The source stops being current;
    its rows are kept for audit, as when a newer file replaces it."""
    ctx.require_admin()
    s = ctx.db.query(InventorySource).filter(InventorySource.id == source_id, InventorySource.tenant_id == ctx.tenant_id,
                                             InventorySource.kind.in_(("master", "azure")), InventorySource.is_current.is_(True)).first()
    if s is None:
        raise HTTPException(404, "Server list not found")
    s.is_current = False
    ctx.log("inventory", s.id, f"Removed server list {s.label}")
    ctx.db.commit()
    return {"removed": s.id}


# ── server lookup (spec 8.2) ──────────────────────────────────────────────
def _msl_estate_visible(ctx: VmCtx, item) -> bool:
    from app.services.vm.device_search import _estate_from_business
    est = _estate_from_business((item.data or {}).get("business"), ctx.tenant_estates)
    return est is not None and est.id in {e.id for e in ctx.estates}


def _device_estate_ids(ctx: VmCtx, key: str) -> set:
    """Visible estates a device key belongs to (Tenable assets + Master Server List Business)."""
    from app.services.vm.device_search import _estate_from_business
    visible = {e.id for e in ctx.estates}
    out = {eid for (eid,) in ctx.db.query(VmAsset.estate_id).filter(
        VmAsset.tenant_id == ctx.tenant_id, VmAsset.estate_id.in_(visible), VmAsset.short_key == key)}
    srcs = [sid for (sid,) in ctx.db.query(InventorySource.id).filter(
        InventorySource.tenant_id == ctx.tenant_id, InventorySource.is_current.is_(True))]
    if srcs:
        for it in ctx.db.query(InventoryItem).filter(InventoryItem.tenant_id == ctx.tenant_id,
                                                     InventoryItem.source_id.in_(srcs),
                                                     InventoryItem.item_type == "server",
                                                     InventoryItem.short_key == key):
            e = _estate_from_business((it.data or {}).get("business"), ctx.tenant_estates)
            if e is not None and e.id in visible:
                out.add(e.id)
    return out


def _lookup_one(ctx: VmCtx, term: str, wildcard: bool) -> dict:
    t = term.strip()
    key = device_key(t)
    current_src = [s.id for s in ctx.db.query(InventorySource.id).filter(InventorySource.tenant_id == ctx.tenant_id,
                                                                          InventorySource.kind.in_(("master", "azure")),
                                                                          or_(InventorySource.estate_id.is_(None), InventorySource.estate_id.in_([e.id for e in ctx.estates])),
                                                                          InventorySource.is_current.is_(True))]
    iq = ctx.db.query(InventoryItem).filter(InventoryItem.source_id.in_(current_src))
    visible = [e.id for e in ctx.estates]
    changes = asset_metadata.overrides(ctx.db, ctx.tenant_id, visible)
    name_matches = [aid for aid, change in changes.items() if change.display_name and
                    (t.casefold() in change.display_name.casefold() if wildcard else t.casefold() == change.display_name.casefold())]
    aq = ctx.db.query(VmAsset).filter(VmAsset.tenant_id == ctx.tenant_id, VmAsset.estate_id.in_(visible))
    if wildcard:
        like = f"%{t.lower()}%"
        iq = iq.filter(or_(InventoryItem.short_key.ilike(like), InventoryItem.ip.ilike(like),
                           InventoryItem.instance_id.ilike(like), InventoryItem.name.ilike(like)))
        aq = aq.filter(or_(VmAsset.short_key.ilike(like), VmAsset.ipv4.ilike(like), VmAsset.fqdn.ilike(like),
                           VmAsset.aliases.ilike(like), VmAsset.id.in_(name_matches)))
    else:
        iq = iq.filter(or_(InventoryItem.short_key == key, InventoryItem.ip == t, InventoryItem.instance_id == t))
        aq = aq.filter(or_(VmAsset.short_key == key, VmAsset.ipv4 == t, VmAsset.fqdn.ilike(t), VmAsset.id.in_(name_matches)))
    items = iq.limit(50).all()
    assets = aq.limit(50).all()
    if ctx.sees_all_estates:
        keys = {key} | {a.short_key for a in assets} | {i.short_key for i in items if i.short_key}
    else:
        # Same policy as device_search.build_index: estate-restricted users see only
        # Master Server List rows whose Business maps to a visible estate, no AWS or
        # client-decommissioned lists, and notes only for devices they can see.
        items = [i for i in items if i.item_type == "server" and _msl_estate_visible(ctx, i)]
        keys = {a.short_key for a in assets} | {i.short_key for i in items if i.short_key}
    notes = {n.device_key: n.fields for n in ctx.db.query(ServerNote).filter(ServerNote.tenant_id == ctx.tenant_id,
                                                                             ServerNote.device_key.in_(keys))}
    owners = {(i.data or {}).get("service"): (i.data or {}).get("owner") for i in ctx.db.query(InventoryItem).filter(
        InventoryItem.source_id.in_(current_src), InventoryItem.item_type == "owner")}
    codes = {e.id: e.code for e in ctx.estates}
    sightings = []
    by_estate = defaultdict(list)
    for a in assets:
        by_estate[a.estate_id].append(a)
    from app.models.vm import DeviceExclusion
    excl = {(x.estate_id, x.device_key): x for x in ctx.db.query(DeviceExclusion).filter(
        DeviceExclusion.estate_id.in_(list(by_estate)), DeviceExclusion.device_key.in_(keys))}
    for eid, alist in by_estate.items():
        rows, latest, _ = analysis.snapshot(ctx.db, ctx, [ctx.by_id(eid)])
        for a in alist:
            mine = [r for r in rows if r["asset_id"] == a.id]
            s = analysis.summary(mine)
            fixers = Counter(r["fixer"] for r in mine if r["status"] == analysis.OPEN)
            x = excl.get((eid, a.short_key))
            correction = changes.get(a.id)
            sightings.append({"estate_code": codes[eid], "asset_id": a.id,
                              "name": correction.display_name if correction and correction.display_name else a.name,
                              "ipv4": a.ipv4, "fqdn": a.fqdn, "os": a.os,
                              "host_type": HT.get(asset_metadata.host_type(a.os, a.host_type, correction, raw=ctx.rules_raw), "Other"),
                              "last_upload": latest[eid].week_ending if eid in latest else None,
                              "open_by_class": s["by_class"], "open": s["open"], "high_priority": s["high_priority"],
                              "who_fixes": dict(fixers),
                              "exclusion": {"kind": x.kind, "on": x.effective_on, "reason": x.reason} if x else None})
    servers, aws, decom = [], [], []
    for i in items:
        d = dict(i.data or {})
        if i.item_type == "server":
            if not d.get("owner") and d.get("service"):
                d["owner"] = owners.get(d["service"])
            servers.append(d)
        elif i.item_type == "aws":
            aws.append(d)
        elif i.item_type == "decom":
            decom.append(d)
    return {"term": t, "match": "wildcard" if wildcard else "exact", "servers": servers, "aws": aws,
            "client_decommissioned": decom, "tenable": sightings, "notes": notes}


@router.get("/lookup/search")
def lookup_search(q: str = Query(..., min_length=1, max_length=2000), host_type: Optional[str] = Query(None),
                  ctx: VmCtx = Depends(vm_context)):
    """Multi-field device search (Addendum 1): name, IP, FQDN, OS, role, service,
    owner, tenant, AWS and decommissioned lists; see services/vm/device_search.py."""
    from app.services.vm import device_search as DS
    try:
        searches = DS.parse_searches(q)
    except DS.SearchError as e:
        raise HTTPException(422, str(e))
    devs = DS.build_index(ctx, host_type)
    return {"searches": [DS.run(devs, text, terms) for text, terms in searches[:20]]}


@router.get("/lookup")
def lookup(q: str = Query(..., min_length=2, max_length=500), ctx: VmCtx = Depends(vm_context)):
    """Look up servers by name, FQDN, IP or AWS instance ID (comma-separated)."""
    out = []
    for term in [x for x in q.split(",") if x.strip()][:20]:
        res = _lookup_one(ctx, term, wildcard=False)
        if not (res["servers"] or res["aws"] or res["tenable"] or res["notes"]):
            res = _lookup_one(ctx, term, wildcard=True)
        out.append(res)
    return {"results": out}


class NoteIn(BaseModel):
    fields: dict = Field(default_factory=dict)


@router.put("/notes/{device}")
def put_note(device: str, body: NoteIn, ctx: VmCtx = Depends(vm_context)):
    if not ctx.writable:
        raise HTTPException(403, "Read-only access")
    key = device_key(device)
    if not ctx.org_wide_writer:
        # Notes are organisation-wide records keyed by device name: an estate-restricted
        # writer may only touch devices that belong to an estate they can write.
        est = _device_estate_ids(ctx, key)
        if not est:
            raise HTTPException(404, "Device not found")
        if not (est & ctx.writable):
            raise HTTPException(403, "You have read-only access to this device's estate")
    allowed = {"owner", "ip", "role", "service", "notes"}
    fields = {k: str(v)[:2000] for k, v in body.fields.items() if k in allowed}
    n = ctx.db.query(ServerNote).filter(ServerNote.tenant_id == ctx.tenant_id, ServerNote.device_key == key).first()
    if n is None:
        n = ServerNote(tenant_id=ctx.tenant_id, device_key=key, fields=fields, updated_by=ctx.user.id)
        ctx.db.add(n)
        ctx.db.flush()
    else:
        n.fields, n.updated_by = {**(n.fields or {}), **fields}, ctx.user.id
    ctx.log("server_note", n.id, f"Updated team notes for {key}", fields=sorted(fields))
    ctx.db.commit()
    return {"device_key": key, "fields": n.fields}
