"""Server remediation worklist. Mutations affect only worklist metadata."""
from collections import defaultdict
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from openpyxl import Workbook
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert

from app.api.vm.exports import _file, _org
from app.models.vm import VmAsset, VmFinding, VmUpload, VmWorklistServer, VmWorklistTrim
from app.services.vm import analysis, asset_metadata, exports, scoring
from app.services.vm.scope import VmCtx, vm_context

router = APIRouter(prefix="/worklist", tags=["Vulnerability Manager"])

Status = Literal["To do", "In progress", "Waiting", "Done"]
Reason = Literal["Cannot be fixed", "Low business impact", "Other"]
Sort = Literal["findings", "high_priority", "oldest", "name"]


class WorklistFilters(BaseModel):
    estates: str | None = None
    host_type: Literal["S", "D", "O", ""] | None = None
    period: str = "7d"
    start: str | None = None
    end: str | None = None
    q: str = Field("", max_length=200)
    severity: Literal["Critical", "High", "Medium", "Low", "Info", ""] = ""
    high_priority: bool = False
    exploitable: bool = False
    age: int = Field(0, ge=0, le=36500)
    status: Status | Literal[""] = ""
    sort: Sort = "findings"
    show_trimmed: bool = False
    page: int = Field(1, ge=1, le=10000)


class ServerUpdate(BaseModel):
    status: Status | None = None
    note: str | None = Field(None, max_length=2000, pattern=r"^[^\x00]*$")


class TrimChange(BaseModel):
    finding_id: str | None = Field(None, max_length=64)
    reason: Reason | None = None
    restore: bool = False


def _finding_ref(plugin_id, finding_key):
    return f"{plugin_id}:{finding_key}"


def _scoped_rows(ctx: VmCtx, filters: WorklistFilters, sel):
    if not sel or filters.host_type in ("D", "O"):
        return []
    estate_ids = [e.id for e in sel]
    latest = analysis.latest_uploads(ctx.db, ctx.tenant_id, estate_ids)
    if not latest:
        return []
    anchor = max(u.week_ending for u in latest.values())
    try:
        start, end = analysis.period_range(filters.period, anchor, filters.start, filters.end,
                                           earliest=analysis.earliest_week(ctx.db, sel) if filters.period == "all" else None)
    except ValueError as error:
        raise HTTPException(422, "Invalid period dates") from error
    uploads = analysis.latest_uploads(ctx.db, ctx.tenant_id, estate_ids, start, end)
    if not uploads:
        return []
    rows, _, _ = analysis.snapshot(ctx.db, ctx, sel, skip_tenable_fixed=True, uploads=uploads)
    return [row for row in rows if row["host_type"] == "S" and row["status"] == analysis.OPEN]


def _servers(ctx: VmCtx, filters: WorklistFilters, sel, *, include_trimmed: bool):
    rows = _scoped_rows(ctx, filters, sel)
    ids = {row["asset_id"] for row in rows}
    if not ids:
        return []
    estate_codes = {estate.id: estate.code for estate in sel}
    states = {r.asset_id: r for r in ctx.db.query(VmWorklistServer).filter(
        VmWorklistServer.tenant_id == ctx.tenant_id, VmWorklistServer.estate_id.in_(estate_codes),
        VmWorklistServer.asset_id.in_(ids))}
    trims = defaultdict(dict)
    for r in ctx.db.query(VmWorklistTrim).filter(
        VmWorklistTrim.tenant_id == ctx.tenant_id, VmWorklistTrim.estate_id.in_(estate_codes),
        VmWorklistTrim.asset_id.in_(ids)):
        trims[r.asset_id][r.finding_ref] = r.reason

    servers = {}
    q = filters.q.strip().casefold()
    for row in rows:
        aid = row["asset_id"]
        state = states.get(aid)
        status = state.status if state else "To do"
        if filters.status and status != filters.status:
            continue
        if filters.severity and row["severity"] != filters.severity:
            continue
        if (filters.high_priority and not row["high_priority"]) or (filters.exploitable and not row["exploitable"]):
            continue
        if (row["age"] or 0) < filters.age:
            continue
        if q and q not in " ".join(str(row[k] or "") for k in ("host", "ipv4", "plugin_name", "plugin_id")).casefold():
            continue
        rules = trims[aid]
        whole = rules.get("*")
        trim = rules.get(_finding_ref(row["plugin_id"], row["finding_key"]))
        if (whole or trim) and not include_trimmed:
            continue
        server = servers.setdefault(aid, {"id": aid, "estate": estate_codes[row["estate_id"]], "name": row["host"],
                                          "ip": row["ipv4"], "status": status, "note": state.note if state else "",
                                          "trim": whole, "writable": row["estate_id"] in ctx.writable, "findings": []})
        server["findings"].append({k: row[k] for k in ("id", "plugin_id", "plugin_name", "severity", "age",
                                                      "high_priority", "exploitable")} | {"trim": trim})
    order = {"findings": lambda s: -len(s["findings"]),
             "high_priority": lambda s: -sum(f["high_priority"] for f in s["findings"]),
             "oldest": lambda s: -max(f["age"] or 0 for f in s["findings"]), "name": lambda _: 0}[filters.sort]
    result = sorted(servers.values(), key=lambda s: (order(s), s["name"].casefold(), s["id"]))
    for server in result:
        server["findings"].sort(key=lambda f: (scoring.CLASSES.index(f["severity"]), -(f["age"] or 0), f["id"]))
    return result


@router.get("")
def worklist(filters: Annotated[WorklistFilters, Query()], response: Response,
             ctx: VmCtx = Depends(vm_context)):
    servers = _servers(ctx, filters, ctx.select(filters.estates), include_trimmed=filters.show_trimmed)
    shown = servers[(filters.page - 1) * 50:filters.page * 50]
    for server in shown:
        server["finding_count"] = len(server["findings"])
        server["findings"] = server["findings"][:250]
    response.headers["Cache-Control"] = "private, no-store"
    return {"servers": shown, "total": len(servers)}


@router.get("/export")
def export_worklist(filters: Annotated[WorklistFilters, Query()], ctx: VmCtx = Depends(vm_context)):
    sel = ctx.select(filters.estates)
    servers = _servers(ctx, filters, sel, include_trimmed=False)
    if sum(len(s["findings"]) for s in servers) > 50000:
        raise HTTPException(422, "Narrow the worklist filters before exporting")
    wb = Workbook()
    wb.remove(wb.active)
    exports.add_sheet(wb, "Server worklist",
                      ["Estate", "Server", "IP", "Status", "Note", "Plugin ID", "Vulnerability",
                       "Severity", "Age", "High priority", "Exploitable"],
                      [[s["estate"], s["name"], s["ip"], s["status"], s["note"], f["plugin_id"],
                        f["plugin_name"], f["severity"], f["age"], f["high_priority"], f["exploitable"]]
                       for s in servers for f in s["findings"]])
    name = exports.file_name(_org(ctx), "server-worklist", [e.code for e in sel], "S", "xlsx")
    return _file(ctx, exports.to_bytes(wb), name, exports.XLSX, "server worklist", sel)


def _writable_server(ctx, asset_id):
    asset = ctx.db.query(VmAsset).filter_by(id=asset_id, tenant_id=ctx.tenant_id).first()
    if not asset:
        raise HTTPException(404, "Server not found")
    ctx.by_id(asset.estate_id, write=True)
    correction = asset_metadata.overrides(ctx.db, ctx.tenant_id, [asset.estate_id]).get(asset.id)
    if asset_metadata.host_type(asset.os, asset.host_type, correction, raw=ctx.rules_raw) != "S":
        raise HTTPException(404, "Server not found")
    return asset


@router.patch("/servers/{asset_id}")
def update_server(asset_id: str, body: ServerUpdate, ctx: VmCtx = Depends(vm_context)):
    asset = _writable_server(ctx, asset_id)
    changes = body.model_dump(exclude_none=True)
    if changes:
        stmt = insert(VmWorklistServer).values(asset_id=asset_id, tenant_id=ctx.tenant_id, estate_id=asset.estate_id,
                                                **({"status": "To do", "note": ""} | changes))
        ctx.db.execute(stmt.on_conflict_do_update(index_elements=["asset_id"],
                                                  set_=changes | {"updated_at": func.now()}))
        ctx.log("vm_worklist", asset_id, "Updated worklist server", fields=sorted(changes))
        ctx.db.commit()
    return {"updated": bool(changes)}


@router.put("/servers/{asset_id}/trim")
def change_trim(asset_id: str, body: TrimChange, ctx: VmCtx = Depends(vm_context)):
    asset = _writable_server(ctx, asset_id)
    if body.restore == (body.reason is not None):
        raise HTTPException(422, "Select a trim reason or explicitly request restoration")
    ref = "*"
    if body.finding_id:
        finding = (ctx.db.query(VmFinding).join(VmUpload, VmUpload.id == VmFinding.upload_id)
                   .filter(VmFinding.id == body.finding_id, VmFinding.asset_id == asset_id,
                           VmFinding.tenant_id == ctx.tenant_id, VmFinding.estate_id == asset.estate_id,
                           VmUpload.tenant_id == ctx.tenant_id, VmUpload.estate_id == asset.estate_id,
                           VmUpload.is_current.is_(True)).first())
        if finding is None:
            raise HTTPException(404, "Finding not found for this server")
        ref = _finding_ref(finding.plugin_id, finding.finding_key)
    scope = {"asset_id": asset_id, "tenant_id": ctx.tenant_id, "estate_id": asset.estate_id, "finding_ref": ref}
    if body.reason is None:
        ctx.db.query(VmWorklistTrim).filter_by(**scope).delete()
    else:
        stmt = insert(VmWorklistTrim).values(**scope, reason=body.reason)
        ctx.db.execute(stmt.on_conflict_do_update(constraint="uq_vm_worklist_trim_scope",
                                                  set_={"reason": body.reason, "updated_at": func.now()}))
    ctx.log("vm_worklist", asset_id, "Trimmed worklist item" if body.reason else "Restored worklist item",
            scope="server" if ref == "*" else "finding")
    ctx.db.commit()
    return {"trimmed": body.reason is not None}
