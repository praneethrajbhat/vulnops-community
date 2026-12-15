"""Save a reviewed upload batch (runs in Celery; see api/vm/uploads.py).

All files of a batch are saved in ONE database transaction: either every
ready file is saved or none is.
"""
from pathlib import Path

from app.models.vm import VmUploadBatch
from app.services.vm import analysis, ingest


def save_batch(ctx, b: VmUploadBatch) -> list:
    saved = []
    if b.kind == "weekly":
        by_id = {e.id: e for e in ctx.estates}
        items = ingest.pair_and_evaluate(ctx.db, [dict(it) for it in b.items], b.week_ending, by_id)
        by_key = {it.get("key"): it for it in items if it.get("key")}
        if any(it.get("status") == "blocked" and not it.get("skip") for it in items):
            raise ValueError("A file has unresolved blockers; review the batch again.")
        for it in items:
            if it.get("status") != "ready" or it.get("skip"):
                continue
            estate = ctx.by_id(it["chosen_estate_id"], write=True)
            staged = ingest.staged_for(by_key, it)
            up = ingest.commit_weekly_item(ctx.db, b, it, estate, ctx.user.id, bool(ctx.settings.get("kev_oob")),
                                           staged=staged)
            if it.get("paired_with"):
                partner = by_key[it["paired_with"]]
                partner["status"], partner["upload_id"] = "saved", up.id
            ctx.db.flush()
            analysis.recompute_tracker(ctx.db, ctx, estate)
            ctx.log("vm_upload", up.id, f"Saved {estate.code} {b.week_ending} from {it['file_name']}",
                    replaced=up.replaces_upload_id, counts=up.counts)
            it["status"], it["upload_id"] = "saved", up.id
            saved.append({"upload_id": up.id, "estate_code": estate.code, "file_name": it["file_name"],
                          "replaced": bool(up.replaces_upload_id), "counts": up.counts})
        b.items = items
    else:
        summary = next((it for it in b.items if it.get("kind") == "summary"), None)
        if summary is None:
            raise ValueError("Nothing to save")
        staged = ingest._load(Path(summary["staging"]))
        for eid, devs in staged["by_estate"].items():
            estate = ctx.by_id(eid, write=True)
            up = ingest.commit_scan_health(ctx.db, estate, b.week_ending, staged["files"], devs, ctx.user.id, b.id)
            ctx.log("vm_upload", up.id, f"Saved scan health {estate.code} {b.week_ending}", counts=up.counts)
            saved.append({"upload_id": up.id, "estate_code": estate.code, "counts": up.counts,
                          "replaced": bool(up.replaces_upload_id)})
    return saved
