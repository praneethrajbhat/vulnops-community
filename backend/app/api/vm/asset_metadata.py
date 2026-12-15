"""Read and update asset corrections within the selected estate."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_
from sqlalchemy.dialects.postgresql import insert

from app.models.vm import VmAsset, VmAssetCorrection
from app.services.vm.scope import VmCtx, vm_context
from app.services.vm.tenable_csv import device_key

router = APIRouter(prefix="/asset-corrections", tags=["Vulnerability Manager"])


class CorrectionIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    estate_id: str
    device: str = Field(min_length=1, max_length=255)
    display_name: str | None = Field(None, min_length=1, max_length=255, pattern=r"^[^\x00]*$")
    host_type: Literal["S", "D", "O"] | None = None
    reason: str | None = Field(None, max_length=500, pattern=r"^[^\x00]*$")


@router.get("")
def list_corrections(ctx: VmCtx = Depends(vm_context)):
    estates = {estate.id: estate.code for estate in ctx.estates}
    data = (ctx.db.query(VmAssetCorrection, VmAsset).join(VmAsset, VmAsset.id == VmAssetCorrection.asset_id)
            .filter(VmAssetCorrection.tenant_id == ctx.tenant_id, VmAssetCorrection.estate_id.in_(estates),
                    VmAsset.tenant_id == ctx.tenant_id, VmAsset.estate_id == VmAssetCorrection.estate_id)
            .order_by(VmAsset.name).limit(2000))
    return {"corrections": [{"asset_id": asset.id, "estate": estates[asset.estate_id], "original_name": asset.name,
                             "ip": asset.ipv4, "display_name": row.display_name, "host_type": row.host_type,
                             "reason": row.reason, "writable": asset.estate_id in ctx.writable} for row, asset in data]}


@router.put("")
def set_correction(body: CorrectionIn, ctx: VmCtx = Depends(vm_context)):
    estate = ctx.by_id(body.estate_id, write=True)
    value = body.device.casefold()
    records = (ctx.db.query(VmAsset).filter(VmAsset.tenant_id == ctx.tenant_id, VmAsset.estate_id == estate.id)
               .filter(or_(func.lower(VmAsset.name) == value, func.lower(VmAsset.fqdn) == value,
                           VmAsset.ipv4 == value, VmAsset.short_key == device_key(value))).limit(2).all())
    if not records:
        raise HTTPException(404, "Asset not found")
    if len(records) != 1:
        raise HTTPException(409, "More than one asset matches. Enter an exact device address.")
    asset, = records
    changes = body.model_dump(exclude_unset=True, include={"display_name", "host_type", "reason"})
    if not changes or not any(changes.get(key) for key in ("display_name", "host_type")):
        raise HTTPException(422, "Provide an asset name or type correction")
    stmt = insert(VmAssetCorrection).values(asset_id=asset.id, tenant_id=ctx.tenant_id, estate_id=estate.id, **changes)
    ctx.db.execute(stmt.on_conflict_do_update(index_elements=["asset_id"], set_=changes | {"updated_at": func.now()}))
    ctx.log("vm_asset", asset.id, "Updated asset correction", fields=sorted(changes))
    ctx.db.commit()
    return {"asset_id": asset.id}


@router.delete("/{asset_id}/{kind}")
def remove_correction(asset_id: str, kind: Literal["name", "type"], ctx: VmCtx = Depends(vm_context)):
    query = ctx.db.query(VmAssetCorrection).filter_by(asset_id=asset_id, tenant_id=ctx.tenant_id)
    correction = query.with_for_update().first()
    if correction is None:
        raise HTTPException(404, "Asset correction not found")
    ctx.by_id(correction.estate_id, write=True)
    if kind == "name":
        correction.display_name = None
    else:
        correction.host_type = correction.reason = None
    if not correction.display_name and not correction.host_type:
        ctx.db.delete(correction)
    ctx.log("vm_asset", asset_id, "Removed asset correction", field=kind)
    ctx.db.commit()
    return {"removed": kind}
