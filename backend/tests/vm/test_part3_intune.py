"""Mocked Graph pages, scoped estate comparison, and provider isolation."""
from uuid import uuid4

import httpx

from app.models.vm import VmConnection
from app.services.vm import connections
from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host

DIRECTORY = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
APP = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
FIELDS = "/v1.0/deviceManagement/managedDevices"


def _add(db, org, estate, name):
    conn = VmConnection(id=str(uuid4()), tenant_id=org["tenant"].id, estate_id=org["estates"][estate],
                        provider="intune", source_account=DIRECTORY, name=name,
                        version=1, enabled=True, last_test_status="ok")
    conn.encrypted_credentials = connections.seal(conn, {"client_id": APP, "client_secret": "dummy-s"})
    db.add(conn)
    db.commit()
    return f"/api/vm/connections/{conn.id}"


def test_intune_mock_pages_and_estate_scope(client, db, org, monkeypatch):
    owner, foreign = org["h"]["admin"], org["h"]["other"]
    weekly(client, owner, "2026-11-06", "corp.csv", [
        finding("one", host("corp-existing", "desktop"), "123456"),
        finding("two", host("corp-notmanaged", "desktop"), "123456"),
    ])
    path = _add(db, org, "CORP", "Intune fixture")
    alt = _add(db, org, "RND", "Other estate")
    assert client.put(path + "/intune-mapping", headers=owner, json={"device_prefix": "corp-"}).status_code == 200
    assert client.put(alt + "/intune-mapping", headers=owner,
                      json={"dedicated_directory": True}).status_code == 409
    assert client.put(path + "/intune-mapping", headers=foreign,
                      json={"device_prefix": "corp-"}).status_code == 404

    def reply(req):
        if req.method == "POST":
            assert req.url.host == "login.microsoftonline.com" and DIRECTORY in req.url.path
            return httpx.Response(200, json={"access_token": "dummy-token"})
        assert req.url.host == "graph.microsoft.com" and req.url.path == FIELDS
        assert req.headers["Authorization"] == "Bearer dummy-token"
        if "cursor" in req.url.params:
            return httpx.Response(200, json={"value": [
                {"id": "2", "deviceName": "corp-only-intune", "operatingSystem": "Windows",
                 "complianceState": "noncompliant", "lastSyncDateTime": "2026-09-01T00:00:00Z"},
                {"id": "3", "deviceName": "rnd-unmapped", "operatingSystem": "Windows"},
            ]})
        return httpx.Response(200, json={"value": [
            {"id": "1", "deviceName": "corp-existing", "operatingSystem": "Windows", "complianceState": "compliant"},
        ], "@odata.nextLink": f"https://graph.microsoft.com{FIELDS}?cursor=1"})

    monkeypatch.setattr(connections, "provider_client", lambda: httpx.Client(transport=httpx.MockTransport(reply)))
    assert client.post(path + "/sync", headers=owner, json={"idempotency_key": str(uuid4())}).status_code == 202
    result = client.get("/api/vm/scan-health/intune?estates=CORP", headers=owner)
    assert result.headers["cache-control"] == "private, no-store"
    comparison, = result.json()["comparisons"]
    assert comparison["managed_devices"] == 2 and comparison["tenable_desktops"] == 2
    assert comparison["counts"] == {"Missing from Tenable": 1, "Missing from Intune": 1, "Stale sync": 2, "Non-compliant": 1}
    assert all("rnd-unmapped" != row["name"] for row in comparison["devices"])
    assert client.get("/api/vm/scan-health/intune?estates=CORP", headers=foreign).json()["comparisons"] == []
    assert client.get("/api/vm/scan-health/intune?estates=RND", headers=owner).json()["comparisons"] == []
    assert client.patch(path, headers=owner, json={"enabled": False}).status_code == 200
    assert client.get("/api/vm/scan-health/intune?estates=CORP", headers=owner).json()["comparisons"] == []


def test_graph_cannot_follow_an_out_of_scope_continuation(client, db, org, monkeypatch):
    path = _add(db, org, "CORP", "Unsafe continuation fixture")
    owner = org["h"]["admin"]
    client.put(path + "/intune-mapping", headers=owner, json={"device_prefix": "corp-"})
    seen = []

    def reply(req):
        seen.append(req.url.host)
        if req.method == "POST":
            return httpx.Response(200, json={"access_token": "dummy-token"})
        return httpx.Response(200, json={"value": [], "@odata.nextLink": "https://invalid.invalid/next"})

    monkeypatch.setattr(connections, "provider_client", lambda: httpx.Client(transport=httpx.MockTransport(reply)))
    result = client.post(path + "/sync", headers=owner, json={"idempotency_key": str(uuid4())})
    assert result.status_code == 202
    job, = client.get(path + "/jobs", headers=owner).json()["jobs"]
    assert job["status"] == "failed" and job["result"] is None
    assert seen == ["login.microsoftonline.com", "graph.microsoft.com"]
