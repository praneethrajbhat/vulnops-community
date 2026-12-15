"""Shared saved searches and the ideas board (spec 8.2). Every change is logged."""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.models.user import User
from app.models.vm import ChangeLog, Idea, SavedSearch
from app.services.vm.scope import VmCtx, vm_context

router = APIRouter(tags=["Vulnerability Manager"])

IDEA_STATUSES = ["New", "Under review", "Planned", "In progress", "Done", "Not doing"]
_SEARCH_KEYS = {"q", "chips", "group_by", "status", "host_type"}


def _names(ctx: VmCtx, ids) -> dict:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return {u.id: (u.full_name or u.email) for u in ctx.db.query(User).filter(User.id.in_(ids),
                                                                              User.tenant_id == ctx.tenant_id)}


def _can_edit(ctx: VmCtx, created_by: Optional[str]) -> bool:
    return ctx.admin or created_by == ctx.user.id


# ── saved searches (shared within the organisation) ────────────────────────
class SavedSearchIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    query: dict


def _clean_query(q: dict) -> dict:
    out = {k: v for k, v in (q or {}).items() if k in _SEARCH_KEYS}
    chips = out.get("chips") or []
    if not isinstance(chips, list) or len(chips) > 30:
        raise HTTPException(422, "A saved search can hold at most 30 filters")
    out["chips"] = [{k: str(c.get(k, ""))[:200] for k in ("field", "op", "value", "join") if k in c}
                    for c in chips if isinstance(c, dict)]
    if "q" in out:
        out["q"] = str(out["q"] or "")[:200]
    return out


def _search_out(s: SavedSearch, names: dict, ctx: VmCtx) -> dict:
    return {"id": s.id, "name": s.name, "query": s.query, "created_by": names.get(s.created_by),
            "updated_by": names.get(s.updated_by), "created_at": s.created_at, "updated_at": s.updated_at,
            "can_edit": _can_edit(ctx, s.created_by)}


@router.get("/saved-searches")
def list_saved_searches(ctx: VmCtx = Depends(vm_context)):
    rows = ctx.db.query(SavedSearch).filter(SavedSearch.tenant_id == ctx.tenant_id).order_by(SavedSearch.name).all()
    names = _names(ctx, [r.created_by for r in rows] + [r.updated_by for r in rows])
    return {"items": [_search_out(r, names, ctx) for r in rows]}


def _unique(ctx: VmCtx, name: str, exclude: Optional[str] = None):
    q = ctx.db.query(SavedSearch).filter(SavedSearch.tenant_id == ctx.tenant_id, SavedSearch.name == name)
    if exclude:
        q = q.filter(SavedSearch.id != exclude)
    if q.first():
        raise HTTPException(409, f"A saved search called '{name}' already exists")


@router.post("/saved-searches", status_code=201)
def create_saved_search(body: SavedSearchIn, ctx: VmCtx = Depends(vm_context)):
    name = body.name.strip()
    _unique(ctx, name)
    s = SavedSearch(tenant_id=ctx.tenant_id, name=name, query=_clean_query(body.query), created_by=ctx.user.id,
                    updated_by=ctx.user.id)
    ctx.db.add(s)
    ctx.db.flush()
    ctx.log("saved_search", s.id, f"Saved search '{name}' created")
    ctx.db.commit()
    return _search_out(s, _names(ctx, [ctx.user.id]), ctx)


def _get_search(ctx: VmCtx, sid: str) -> SavedSearch:
    s = ctx.db.query(SavedSearch).filter(SavedSearch.id == sid, SavedSearch.tenant_id == ctx.tenant_id).first()
    if s is None:
        raise HTTPException(404, "Saved search not found")
    if not _can_edit(ctx, s.created_by):
        raise HTTPException(403, "Only the person who saved it, or an admin, can change it")
    return s


@router.put("/saved-searches/{sid}")
def update_saved_search(sid: str, body: SavedSearchIn, ctx: VmCtx = Depends(vm_context)):
    s = _get_search(ctx, sid)
    name = body.name.strip()
    _unique(ctx, name, exclude=s.id)
    old = s.name
    s.name, s.query, s.updated_by = name, _clean_query(body.query), ctx.user.id
    ctx.log("saved_search", s.id, f"Saved search '{old}' updated" + (f" (renamed to '{name}')" if old != name else ""))
    ctx.db.commit()
    return _search_out(s, _names(ctx, [s.created_by, s.updated_by]), ctx)


@router.delete("/saved-searches/{sid}")
def delete_saved_search(sid: str, ctx: VmCtx = Depends(vm_context)):
    s = _get_search(ctx, sid)
    ctx.log("saved_search", s.id, f"Saved search '{s.name}' deleted", query=s.query)
    ctx.db.delete(s)
    ctx.db.commit()
    return {"deleted": sid}


# ── ideas board ────────────────────────────────────────────────────────────
class IdeaIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: Optional[str] = Field(None, max_length=5000)


class IdeaPatch(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=200)
    body: Optional[str] = Field(None, max_length=5000)
    status: Optional[str] = None
    owner_id: Optional[str] = None


def _idea_out(i: Idea, names: dict, ctx: VmCtx, n: int) -> dict:
    return {"id": i.id, "n": n, "title": i.title, "body": i.body, "status": i.status, "owner_id": i.owner_id,
            "owner": names.get(i.owner_id), "created_by": names.get(i.created_by), "created_at": i.created_at,
            "updated_at": i.updated_at, "can_delete": _can_edit(ctx, i.created_by)}


@router.get("/ideas")
def list_ideas(ctx: VmCtx = Depends(vm_context)):
    rows = ctx.db.query(Idea).filter(Idea.tenant_id == ctx.tenant_id).order_by(Idea.created_at).all()
    names = _names(ctx, [r.owner_id for r in rows] + [r.created_by for r in rows])
    people = ctx.db.query(User).filter(User.tenant_id == ctx.tenant_id, User.is_active.is_(True)).all()
    items = [_idea_out(r, names, ctx, n) for n, r in enumerate(rows, start=1)]
    return {"items": list(reversed(items)), "statuses": IDEA_STATUSES,
            "people": [{"id": u.id, "name": u.full_name or u.email} for u in people]}


@router.post("/ideas", status_code=201)
def create_idea(body: IdeaIn, ctx: VmCtx = Depends(vm_context)):
    i = Idea(tenant_id=ctx.tenant_id, title=body.title.strip(), body=(body.body or "").strip() or None,
             status="New", created_by=ctx.user.id)
    ctx.db.add(i)
    ctx.db.flush()
    ctx.log("idea", i.id, f"Idea added: {i.title}")
    ctx.db.commit()
    n = ctx.db.query(Idea).filter(Idea.tenant_id == ctx.tenant_id).count()
    return _idea_out(i, _names(ctx, [ctx.user.id]), ctx, n)


@router.patch("/ideas/{idea_id}")
def update_idea(idea_id: str, body: IdeaPatch, ctx: VmCtx = Depends(vm_context)):
    """Anyone in the organisation can edit an idea and move its status (shared
    board, spec 8.2); every change is logged with who made it."""
    i = ctx.db.query(Idea).filter(Idea.id == idea_id, Idea.tenant_id == ctx.tenant_id).first()
    if i is None:
        raise HTTPException(404, "Idea not found")
    data = body.model_dump(exclude_unset=True)
    if "status" in data and data["status"] not in IDEA_STATUSES:
        raise HTTPException(422, f"Status must be one of: {', '.join(IDEA_STATUSES)}")
    if data.get("owner_id"):
        if ctx.db.query(User).filter(User.id == data["owner_id"], User.tenant_id == ctx.tenant_id).first() is None:
            raise HTTPException(404, "User not found")
    changes = []
    for k, v in data.items():
        v = v.strip() if isinstance(v, str) else v
        if k == "body":
            v = v or None
        if getattr(i, k) != v:
            changes.append(f"{k}: {getattr(i, k) or '-'} -> {v or '-'}" if k != "body" else "description edited")
            setattr(i, k, v)
    if changes:
        ctx.log("idea", i.id, "; ".join(changes)[:255])
    ctx.db.commit()
    return {"id": i.id, "status": i.status, "title": i.title, "body": i.body, "owner_id": i.owner_id}


@router.delete("/ideas/{idea_id}")
def delete_idea(idea_id: str, ctx: VmCtx = Depends(vm_context)):
    i = ctx.db.query(Idea).filter(Idea.id == idea_id, Idea.tenant_id == ctx.tenant_id).first()
    if i is None:
        raise HTTPException(404, "Idea not found")
    if not _can_edit(ctx, i.created_by):
        raise HTTPException(403, "Only the person who added it, or an admin, can delete it")
    ctx.log("idea", i.id, f"Idea deleted: {i.title}")
    ctx.db.delete(i)
    ctx.db.commit()
    return {"deleted": idea_id}


@router.get("/ideas/{idea_id}/history")
def idea_history(idea_id: str, ctx: VmCtx = Depends(vm_context)):
    if ctx.db.query(Idea).filter(Idea.id == idea_id, Idea.tenant_id == ctx.tenant_id).first() is None:
        raise HTTPException(404, "Idea not found")
    logs = ctx.db.query(ChangeLog).filter(ChangeLog.tenant_id == ctx.tenant_id, ChangeLog.entity_type == "idea",
                                          ChangeLog.entity_id == idea_id).order_by(ChangeLog.created_at).all()
    names = _names(ctx, [l.actor_id for l in logs])
    return {"log": [{"at": l.created_at, "by": names.get(l.actor_id), "what": l.action} for l in logs]}
