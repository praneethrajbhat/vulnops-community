"""Scoped administration for estate reporting subdivisions."""
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from app.models.vm import ClientEstate, InventoryItem, InventorySource
from app.services.vm import subdivisions as service
from app.services.vm.scope import VmCtx, vm_context

router = APIRouter(prefix="/subdivisions", tags=["Vulnerability Manager"])


def _estate(ctx, estate_id):
    ctx.require_admin()
    return ctx.by_id(estate_id, write=True)


def _validate(ctx, estate, config):
    assets = {r.value for r in config.rules if r.kind == "asset"}
    if assets and service.asset_query(ctx, estate).filter(service.VmAsset.id.in_(assets)).count() != len(assets):
        raise HTTPException(422, "Asset membership must refer to assets in the selected estate")
    sources = {r.value for r in config.rules if r.kind == "inventory"}
    if len(service.inventory(ctx, estate, sources)) != len(sources):
        raise HTTPException(422, "Inventory rules require current inventory entries bound to the selected estate")


@router.get("/{estate_id}")
def get_config(estate_id: str, response: Response, ctx: VmCtx = Depends(vm_context)):
    response.headers["Cache-Control"] = "private, no-store"
    return service.configured(_estate(ctx, estate_id))


@router.get("/{estate_id}/inventory")
def list_inventory(estate_id: str, response: Response, q: str = Query("", max_length=120),
                   ctx: VmCtx = Depends(vm_context)):
    estate = _estate(ctx, estate_id)
    query = (ctx.db.query(InventoryItem.id, InventoryItem.name, InventoryItem.ip)
             .join(InventorySource, InventorySource.id == InventoryItem.source_id)
             .filter(InventoryItem.tenant_id == ctx.tenant_id, InventorySource.tenant_id == ctx.tenant_id,
                     InventorySource.estate_id == estate.id, InventorySource.is_current.is_(True),
                     InventorySource.kind.in_(("master", "azure")), InventoryItem.item_type.in_(("server", "aws"))))
    if q.strip():
        query = query.filter(InventoryItem.name.icontains(q.strip(), autoescape=True))
    response.headers["Cache-Control"] = "private, no-store"
    return {"items": [{"id": item.id, "name": item.name, "ip": item.ip}
                      for item in query.order_by(InventoryItem.name, InventoryItem.id).limit(100)]}


@router.post("/{estate_id}/preview")
def preview(estate_id: str, body: service.Configuration, response: Response, ctx: VmCtx = Depends(vm_context)):
    estate = _estate(ctx, estate_id)
    _validate(ctx, estate, body)
    classify = service.classifier(ctx, estate, body)
    counts, samples = Counter(), {}
    for asset in service.bounded_assets(ctx, estate).order_by(service.VmAsset.id).yield_per(500):
        status, target = classify(asset)
        counts[str(target) if target else status] += 1
        shown = samples.setdefault(status, [])
        if len(shown) < 25:
            shown.append({"asset_id": asset.id, "name": asset.name, "status": status, "subdivision": target})
    response.headers["Cache-Control"] = "private, no-store"
    return {"counts": counts, "sample": [item for bucket in samples.values() for item in bucket]}


@router.put("/{estate_id}")
def save_config(estate_id: str, body: service.Configuration, ctx: VmCtx = Depends(vm_context)):
    _estate(ctx, estate_id)
    estate = (ctx.db.query(ClientEstate).filter_by(id=estate_id, tenant_id=ctx.tenant_id, is_active=True)
              .populate_existing().with_for_update().one_or_none())
    if estate is None:
        raise HTTPException(404, "Estate not found")
    _validate(ctx, estate, body)
    estate.subdivision_config = body.model_dump(mode="json")
    ctx.log("estate", estate.id, "Updated reporting subdivisions", subdivisions=len(body.subdivisions), rules=len(body.rules))
    ctx.db.commit()
    return body
