"""Tenable Vulnerability Management exports staged through the CSV preview path."""
import csv
import hashlib
import json
from datetime import datetime, time, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

import httpx

from app.config import get_settings
from app.models.vm import ClientEstate, VmUploadBatch
from app.services.vm import connections, ingest
from app.services.vm.integration_jobs import SyncResult, SyncRetry

MAX_CHUNKS = 128
MAX_FINDINGS = 100000
MAX_CHUNK_BYTES = 16 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
ASSETS = "/assets/export"
VULNS = "/vulns/export"
STATES = {"OPEN": "ACTIVE", "REOPENED": "RESURFACED", "FIXED": "FIXED"}


def _json(client, method, path, headers, *, body=None, limit=65536):
    try:
        with client.stream(method, connections.TENABLE_URL + path, headers=headers, json=body) as response:
            if response.status_code in (409, 429):
                if method == "POST":
                    try:
                        reply = connections.bounded_json(response, 65536)
                        export_id = str(UUID(reply["export_uuid"]))
                    except (ValueError, TypeError, KeyError):
                        pass
                    else:
                        return {"export_uuid": export_id}
                try:
                    delay = int(response.headers.get("retry-after", "60"))
                except ValueError:
                    delay = 60
                raise SyncRetry(delay)
            if response.status_code in (502, 503, 504):
                raise SyncRetry(30)
            response.raise_for_status()
            return connections.bounded_json(response, limit)
    except httpx.RequestError:
        raise SyncRetry(30) from None


def _start(client, path, headers, body):
    return str(UUID(_json(client, "POST", path, headers, body=body)["export_uuid"]))


def _chunks_ready(client, path, headers, export_id):
    data = _json(client, "GET", f"{path}/{UUID(export_id)}/status", headers)
    if data.get("uuid") and str(UUID(data["uuid"])) != export_id:
        raise ValueError("Export response did not match the requested job")
    status = data["status"]
    if status in ("QUEUED", "PROCESSING"):
        raise SyncRetry(30, pending=True)
    if status != "FINISHED" or data.get("chunks_failed") or data.get("chunks_cancelled"):
        raise ValueError("Tenable did not finish every export chunk")
    chunks = data["chunks_available"]
    if not isinstance(chunks, list) or len(chunks) > MAX_CHUNKS or any(type(n) is not int or n < 0 for n in chunks):
        raise ValueError("Invalid or oversized export chunk index")
    return sorted(set(chunks))


def _download(client, path, headers, export_id, chunks):
    chunk_headers = headers | {"Accept": "application/octet-stream"}
    for index in chunks:
        data = _json(client, "GET", f"{path}/{UUID(export_id)}/chunks/{index}", chunk_headers,
                     limit=MAX_CHUNK_BYTES)
        if not isinstance(data, list):
            raise ValueError("Invalid export chunk")
        yield from data


def _tags(row):
    return [{"category": str(tag.get("key") or tag.get("category") or "")[:120],
             "value": str(tag.get("value") or "")}
            for tag in (row.get("tags") or [])[:200] if isinstance(tag, dict)]


def _first(names):
    return str(names[0])[:255] if isinstance(names, list) and names else ""


def _assets(client, headers, export_id, chunks, owner):
    assets = {}
    for row in _download(client, ASSETS, headers, export_id, chunks):
        tags = _tags(row)
        owners = {tag["value"] for tag in tags if tag["category"].replace(" ", "").casefold() == "assetowner"}
        if owners != {owner}:
            continue
        aid = str(UUID(row["id"]))
        assets[aid] = {
            "asset.id": aid, "asset.netbios_name": _first(row.get("netbios_names")),
            "asset.name": _first(row.get("hostnames")), "asset.display_fqdn": _first(row.get("fqdns")),
            "asset.display_ipv4_address": _first(row.get("ipv4s")),
            "asset.operating_system": _first(row.get("operating_systems")),
            "asset.last_authenticated_scan_time": row.get("last_authenticated_scan_date") or "",
            "asset.tags": json.dumps([t for t in tags if len(t["value"]) <= 120]),
        }
        if len(assets) > MAX_FINDINGS:
            raise ValueError("Mapped asset export exceeded its limits")
    return assets


def _normalise(row, assets):
    aid = str(UUID(row["asset"]["uuid"]))
    if aid not in assets:
        return None
    plugin = row["plugin"]
    pid = str(plugin["id"])
    if not (pid.isascii() and pid.isdigit() and len(pid) <= 10):
        raise ValueError("Invalid Tenable plugin identifier")
    state = STATES.get(str(row.get("state", "")).upper())
    severity = str(row.get("severity") or "").title()
    if not state or severity not in ("Critical", "High", "Medium", "Low", "Info"):
        raise ValueError("Unsupported Tenable state or severity")
    port = row.get("port") or {}
    identity = str(row.get("finding_id") or "")
    if not identity:
        identity = hashlib.sha256(json.dumps([aid, pid, port.get("port"), port.get("protocol")]).encode()).hexdigest()
    if len(identity) > 80:
        identity = hashlib.sha256(identity.encode()).hexdigest()
    return {
        **assets[aid], "id": identity, "state": state, "severity": severity,
        "definition.id": pid, "definition.name": str(plugin.get("name") or "")[:512],
        "definition.family": str(plugin.get("family") or "")[:256],
        "definition.description": str(plugin.get("description") or "")[:2000],
        "definition.solution": str(plugin.get("solution") or "")[:2000],
        "definition.cve": ",".join(str(value)[:32] for value in (plugin.get("cve") or [])[:500]),
        "definition.cvss3.base_score": plugin.get("cvss3_base_score"),
        "first_observed": row.get("first_found") or "", "last_seen": row.get("last_found") or "",
        "last_fixed": row.get("last_fixed") or "", "resurfaced_date": row.get("resurfaced_date") or "",
        "port": port.get("port"), "protocol": port.get("protocol"),
        "risk_modified": {"ACCEPTED": "ACCEPTED", "RECASTED": "RECAST"}.get(row.get("severity_modification_type"), ""),
        "output": str(row.get("output") or "")[:2000],
    }


def _parse_download(client, headers, checkpoint, ready, assets):
    normalised = {}
    for key in ("open", "fixed"):
        for row in _download(client, VULNS, headers, checkpoint[key], ready[key]):
            finding = _normalise(row, assets)
            if finding is not None:
                normalised.setdefault((finding["asset.id"], finding["definition.id"], finding["id"]), finding)
            if len(normalised) > MAX_FINDINGS:
                raise ValueError("Mapped vulnerability export exceeded its limits")
    if not normalised:
        return None

    root = Path(get_settings().VM_STAGING_DIR)
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    with TemporaryDirectory(dir=root) as scratch:
        path = Path(scratch) / "tenable.csv"
        with path.open("w", newline="", encoding="utf-8") as target:
            writer = csv.DictWriter(target, fieldnames=list(next(iter(normalised.values()))))
            writer.writeheader()
            for row in normalised.values():
                writer.writerow(row)
                if target.tell() > MAX_SNAPSHOT_BYTES:
                    raise ValueError("Normalized export exceeded its limits")
        return ingest.parse_weekly(str(path))


def _save_preview(db, job, staged, checkpoint):
    from app.api.vm.uploads import _check_open_batches, _staging_room
    from app.models.user import User
    from app.services.vm.scope import build_ctx

    estate = db.get(ClientEstate, job.estate_id)
    ctx = build_ctx(db, db.get(User, job.actor_id), job.tenant_id)
    ctx.by_id(estate.id, write=True)
    _check_open_batches(ctx)
    room = _staging_room(ctx)
    if room <= 0:
        raise ValueError("No staging quota available")
    folder = ingest.staging_dir(job.id)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / "tenable.json.gz"
    ingest._dump(path, staged)
    if path.stat().st_size > room:
        ingest.discard_batch_files(job.id)
        raise ValueError("No staging quota available")
    week = job.created_at.date()
    source = {"provider": "tenable", "connection_id": job.connection_id, "generation": job.generation,
              "export_ids": checkpoint}
    item = {"key": "0", "file_name": "tenable-api.csv", "status": "waiting", "size": path.stat().st_size,
            "staging": str(path), "chosen_estate_id": estate.id, "provider_source": source, "by_tag": True,
            "detection": {"estate_id": estate.id, "estate_code": estate.code, "method": "provider",
                          "content_estate_code": estate.code}}
    item = ingest.evaluate_item(db, item, week, {estate.id: estate}, staged)
    db.add(VmUploadBatch(id=job.id, tenant_id=job.tenant_id, kind="weekly", week_ending=week,
                        status="preview", items=[item], created_by=job.actor_id))
    return {"batch_id": job.id, "preview_status": item["status"], "counts": item["counts"]}


def sync(binding, secrets):
    owner = binding["mapping"].get("asset_owner")
    if not owner:
        raise ValueError("Tenable AssetOwner mapping is required")
    checkpoint = dict(binding["checkpoint"])
    headers = connections.tenable_headers(secrets)
    filters = {"tag.AssetOwner": [owner]}
    through = datetime.combine(binding["week_ending"], time.min, timezone.utc)
    inputs = {
        "assets": (ASSETS, {"chunk_size": 100, "filters": filters}),
        "open": (VULNS, {"num_assets": 50, "include_plugin_output": True,
                         "filters": filters | {"state": ["OPEN", "REOPENED"], "since": 1}}),
        "fixed": (VULNS, {"num_assets": 50, "include_plugin_output": True,
                          "filters": filters | {"state": ["FIXED"],
                                                "last_fixed": int((through - timedelta(days=60)).timestamp())}}),
    }
    with connections.provider_client() as client:
        for key, (path, body) in inputs.items():
            if key not in checkpoint:
                checkpoint[key] = _start(client, path, headers, body)
                raise SyncRetry(15, checkpoint=checkpoint, pending=True)
        ready = {key: _chunks_ready(client, path, headers, checkpoint[key]) for key, (path, _) in inputs.items()}
        assets = _assets(client, headers, checkpoint["assets"], ready["assets"], owner)
        staged = _parse_download(client, headers, checkpoint, ready, assets)
    if staged is None:
        return SyncResult({"asset_count": len(assets), "preview_status": "empty"})
    return SyncResult(
        {"asset_count": len(assets), "finding_count": len(staged["findings"])},
        {"last_preview_on": through.date().isoformat()},
        lambda db, job: _save_preview(db, job, staged, checkpoint),
    )
