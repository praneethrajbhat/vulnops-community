"""Provider connection controls, with dummy credentials and an in-process transport."""
from uuid import uuid4

import httpx
import pytest
from cryptography.exceptions import InvalidTag

from app.models.vm import ChangeLog, VmConnection
from app.services.vm import connections

BASE = "/api/vm/connections"


def test_connection_bindings_rotation_and_deny(client, db, org, monkeypatch):
    owner, reader, foreign = (org["h"][role] for role in ("admin", "eng", "other"))
    creds = {"access_key": "dummy-access", "secret_key": "dummy-secret"}
    value = {"provider": "tenable", "estate_id": org["estates"]["CORP"], "name": "Synthetic connection",
             "source_account": "synthetic", "credentials": creds}
    calls = []

    def handle(request):
        calls.append((request.method, str(request.url)))
        assert request.headers["X-ApiKeys"] == "accessKey=dummy-access;secretKey=dummy-secret"
        return httpx.Response(200, json={"filters": []})

    monkeypatch.setattr(connections, "provider_client", lambda: httpx.Client(transport=httpx.MockTransport(handle)))
    response = client.post(BASE, json=value, headers=owner)
    assert response.status_code == 201 and response.json()["enabled"] is False
    path = BASE + "/" + response.json()["id"]
    for auth, status in ((reader, 403), (foreign, 404)):
        assert client.post(path + "/test", headers=auth).status_code == status
        assert client.put(path + "/credentials", headers=auth, json=creds).status_code == status
    assert client.get(BASE, headers=foreign).json()["connections"] == []
    assert client.get(BASE, headers=reader).status_code == 403
    invalid = client.post(BASE, headers=owner, json=value | {"provider": "bad"})
    assert invalid.status_code == 422 and "dummy-secret" not in invalid.text

    record = db.get(VmConnection, response.json()["id"])
    encrypted = record.encrypted_credentials
    assert "dummy-secret" not in encrypted and connections.unseal(record) == creds
    record.estate_id = org["estates"]["RND"]
    with pytest.raises(InvalidTag):
        connections.unseal(record)
    db.rollback()

    assert client.patch(path, headers=owner, json={"enabled": True}).status_code == 409
    assert client.post(path + "/test", headers=owner).json() == {"status": "ok"}
    assert calls == [("GET", "https://cloud.tenable.com/filters/workbenches/vulnerabilities")]
    assert client.post(path + "/test", headers=owner).status_code == 429
    assert client.patch(path, headers=owner, json={"enabled": True}).json()["enabled"]
    assert client.patch(path, headers=owner, json={"enabled": False}).json()["enabled"] is False
    rotated = client.put(path + "/credentials", headers=owner, json=creds | {"secret_key": "dummy-rotated"})
    assert rotated.json()["enabled"] is False and rotated.json()["last_test_status"] is None
    db.refresh(record)
    assert record.version == 2 and record.generation == 4 and record.encrypted_credentials != encrypted
    assert connections.unseal(record)["secret_key"] == "dummy-rotated"
    assert "dummy-" not in str([row.detail for row in db.query(ChangeLog).filter_by(entity_type="vm_connection")])


def test_graph_connection_test_is_bound_to_entra_directory(client, org, monkeypatch):
    owner = org["h"]["admin"]
    directory = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    app_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    requests = []

    def reply(request):
        requests.append(str(request.url))
        if request.url.host == "login.microsoftonline.com":
            assert b"client_id=" + app_id.encode() in request.content
            assert b"client_secret=dummy-password" in request.content
            return httpx.Response(200, json={"access_token": "dummy-token"})
        assert request.url.host == "graph.microsoft.com"
        assert request.headers["authorization"] == "Bearer dummy-token"
        return httpx.Response(200, json={"value": []})

    monkeypatch.setattr(connections, "provider_client", lambda: httpx.Client(transport=httpx.MockTransport(reply)))
    value = {"provider": "intune", "estate_id": org["estates"]["CORP"], "name": "Synthetic Intune",
             "source_account": directory, "credentials": {"client_id": app_id, "client_secret": "dummy-password"}}
    rejected = client.post(BASE, json=value | {"source_account": "invalid.invalid"}, headers=owner)
    assert rejected.status_code == 422 and not requests
    response = client.post(BASE, json=value, headers=owner)
    assert response.status_code == 201 and "dummy-password" not in response.text
    assert client.post(BASE + "/" + response.json()["id"] + "/test", headers=owner).json() == {"status": "ok"}
    assert requests[0] == f"https://login.microsoftonline.com/{directory}/oauth2/v2.0/token"
    assert requests[1].startswith("https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?")


def test_tenable_asset_owner_mapping_is_disjoint_across_estates(client, org):
    owner = org["h"]["admin"]
    value = {"provider": "tenable", "estate_id": org["estates"]["CORP"], "name": "Synthetic",
             "source_account": "Synthetic account", "credentials": {"access_key": "dummy-a", "secret_key": "dummy-s"}}
    first = client.post(BASE, json=value, headers=owner).json()["id"]
    second = client.post(BASE, json=value | {
        "estate_id": org["estates"]["RND"], "source_account": "SYNTHETIC ACCOUNT",
    }, headers=owner).json()["id"]
    assert client.put(f"{BASE}/{first}/tenable-mapping", headers=owner,
                      json={"asset_owner": "Field Operations"}).status_code == 200
    assert client.put(f"{BASE}/{second}/tenable-mapping", headers=owner,
                      json={"asset_owner": "field operations"}).status_code == 409
    assert client.put(f"{BASE}/{second}/tenable-mapping", headers=owner,
                      json={"asset_owner": "RND"}).status_code == 200


@pytest.mark.parametrize(("provider", "account", "credentials"), [
    ("tenable", "synthetic-account", {"access_key": "dummy-access", "secret_key": "dummy-secret"}),
    ("intune", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
     {"client_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "client_secret": "dummy-secret"}),
])
def test_new_provider_connection_cannot_sync_or_schedule_by_default(client, db, org, monkeypatch,
                                                               provider, account, credentials):
    def unexpected_transport():
        pytest.fail("Disabled connection attempted a provider request")

    monkeypatch.setattr(connections, "provider_client", unexpected_transport)
    owner = org["h"]["admin"]
    response = client.post(BASE, headers=owner, json={
        "provider": provider, "source_account": account, "credentials": credentials,
        "estate_id": org["estates"]["CORP"], "name": "Default-off fixture",
    })
    assert response.status_code == 201
    payload = response.json()
    assert payload["enabled"] is False and payload["schedule_minutes"] is None
    assert "dummy-" not in response.text
    record = db.get(VmConnection, payload["id"])
    assert "dummy-" not in record.encrypted_credentials
    assert connections.unseal(record) == credentials
    path = f"{BASE}/{record.id}"
    assert client.post(path + "/sync", headers=owner, json={"idempotency_key": str(uuid4())}).status_code == 409
    assert client.put(path + "/schedule", headers=owner, json={"minutes": 60}).status_code == 409
    assert client.get(path + "/jobs", headers=org["h"]["other"]).status_code == 404
    assert client.get(path + "/jobs", headers=org["h"]["eng"]).status_code == 403
