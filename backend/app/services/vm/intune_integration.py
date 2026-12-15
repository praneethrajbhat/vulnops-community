"""Read-only Graph inventory comparison against an estate's Tenable desktops."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import httpx

from app.models.vm import VmAsset
from app.services.vm import analysis, asset_metadata, connections
from app.services.vm.integration_jobs import SyncResult, SyncRetry
from app.services.vm.tenable_csv import device_key

PROPERTIES = "id,deviceName,operatingSystem,lastSyncDateTime,complianceState"
COMPLIANCE = {"unknown", "compliant", "noncompliant", "conflict", "error", "inGracePeriod", "configManager"}
DESKTOP_OS = {"windows", "macos", "linux"}
PATH = urlsplit(connections.GRAPH_URL).path


def _continuation(value):
    if not isinstance(value, str) or len(value) > 8192:
        raise ValueError("Invalid Graph continuation")
    url = urlsplit(value)
    if url.scheme != "https" or url.netloc != "graph.microsoft.com" or url.path != PATH or url.fragment:
        raise ValueError("Unexpected Graph continuation destination")
    return value


def _page(client, url, headers, params):
    try:
        with client.stream("GET", url, headers=headers, params=params) as response:
            if response.status_code in (429, 502, 503, 504):
                try:
                    delay = int(response.headers.get("retry-after", "60"))
                except ValueError:
                    delay = 60
                raise SyncRetry(delay)
            response.raise_for_status()
            return connections.bounded_json(response, 2 * 1024 * 1024)
    except httpx.RequestError:
        raise SyncRetry(30) from None


def _inventory(client, token, prefix):
    seen_pages = set()
    devices = {}
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    url = connections.GRAPH_URL
    params = {"$select": PROPERTIES, "$top": 200}
    for _ in range(100):
        if url in seen_pages:
            raise ValueError("Graph repeated a continuation")
        seen_pages.add(url)
        data = _page(client, url, headers, params)
        if not isinstance(data.get("value"), list):
            raise ValueError("Invalid Graph device list")
        for row in data["value"]:
            name = str(row.get("deviceName") or "").strip()
            os_name = str(row.get("operatingSystem") or "").casefold().strip()
            if not name or len(name) > 255 or os_name not in DESKTOP_OS or not name.casefold().startswith(prefix):
                continue
            identity = str(row.get("id") or "")
            if not identity or len(identity) > 128:
                raise ValueError("Missing Graph managed-device identifier")
            compliance = row.get("complianceState")
            last_sync = _date(row.get("lastSyncDateTime"))
            devices.setdefault(identity, {"name": name, "os": os_name,
                                          "last_sync": last_sync.isoformat() if last_sync else None,
                                          "compliance": compliance if compliance in COMPLIANCE else "unknown"})
            if len(devices) > 20000:
                raise ValueError("Graph inventory exceeded its limits")
        next_link = data.get("@odata.nextLink")
        if not next_link:
            return list(devices.values())
        url, params = _continuation(next_link), None
    raise ValueError("Graph inventory exceeded its page limit")


def _date(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value)
        return result.astimezone(timezone.utc) if result.tzinfo else None
    except ValueError:
        return None


def _comparison(db, job, devices, prefix):
    latest = analysis.latest_uploads(db, job.tenant_id, [job.estate_id]).get(job.estate_id)
    tenable = defaultdict(list)
    if latest:
        changes = asset_metadata.overrides(db, job.tenant_id, [job.estate_id])
        for asset in db.query(VmAsset).filter_by(tenant_id=job.tenant_id, estate_id=job.estate_id, last_upload_id=latest.id):
            classified = asset_metadata.host_type(asset.os, asset.host_type, changes.get(asset.id))
            if classified == "D" and asset.name.casefold().startswith(prefix):
                tenable[device_key(asset.name)].append(asset.name)
    graph_counts = Counter(device_key(row["name"]) for row in devices)
    output = []
    for row in devices:
        key = device_key(row["name"])
        issues = []
        if len(tenable[key]) > 1 or graph_counts[key] > 1:
            issues.append("Ambiguous name")
        elif latest and not tenable[key]:
            issues.append("Missing from Tenable")
        last_sync = _date(row["last_sync"])
        if last_sync is None or (job.created_at - last_sync) > timedelta(days=14):
            issues.append("Stale sync")
        if row["compliance"] == "noncompliant":
            issues.append("Non-compliant")
        if issues:
            output.append({**row, "issues": issues})
    for key, names in tenable.items():
        if key not in graph_counts:
            output.extend({"name": name, "os": None, "last_sync": None, "compliance": None,
                           "issues": ["Missing from Intune"]} for name in names)
    counts = Counter(issue for row in output for issue in row["issues"])
    output.sort(key=lambda row: (row["name"].casefold(), row["issues"]))
    return {"comparison": {"tenable_snapshot": latest.week_ending.isoformat() if latest else None,
                            "managed_devices": len(devices), "tenable_desktops": sum(map(len, tenable.values())),
                            "counts": dict(counts), "total_issues": len(output), "devices": output[:500]}}


def sync(binding, secrets):
    mapping = binding["mapping"]
    prefix = str(mapping.get("device_prefix") or "").casefold()
    if not prefix and mapping.get("dedicated_directory") is not True:
        raise ValueError("Intune estate mapping is required")
    with connections.provider_client() as client:
        try:
            token = connections.graph_token(client, binding["source_account"], secrets)
        except httpx.RequestError:
            raise SyncRetry(30) from None
        inventory = _inventory(client, token, prefix)
    return SyncResult({}, None, lambda db, job: _comparison(db, job, inventory, prefix))
