"""Official Tenable HTTP surfaces exercised through a strictly synthetic transport."""
import json
from datetime import timedelta
from uuid import UUID, uuid4

import httpx
import pytest

from app.models.vm import VmFinding, VmIntegrationJob, VmUpload, VmUploadBatch
from app.services.vm import connections, integration_jobs
from tests.vm.test_part3_sync_jobs import _connection
from tests.vm.conftest import weekly
from tests.vm.test_vm_api import base_rows

ASSET_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
FOREIGN_ASSET = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
AMBIGUOUS_ASSET = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"


@pytest.mark.parametrize("manual_exists", [False, True])
def test_tenable_resume_scoped_preview_and_commit(client, db, org, monkeypatch, manual_exists):
    conn = _connection(db, org)
    owner, foreign = org["h"]["admin"], org["h"]["other"]
    ids = [str(uuid4()) for _ in range(3)]
    finding = {"finding_id": "demo-id", "asset": {"uuid": ASSET_ID}, "state": "OPEN", "severity": "high",
               "plugin": {"id": 123456, "name": "Fixture plugin", "description": "Scanner detail", "cve": ["CVE-2026-0001"]},
               "first_found": "2026-11-01T00:00:00Z", "output": "Fixture output"}
    starts = []

    def reply(request):
        assert request.url.host == "cloud.tenable.com"
        assert request.headers["X-ApiKeys"].endswith("secretKey=dummy-s")
        path = request.url.path
        if request.method == "POST":
            data = json.loads(request.content)
            assert data["filters"]["tag.AssetOwner"] == ["synthetic"]
            starts.append(path)
            return httpx.Response(200, json={"export_uuid": ids[len(starts) - 1]})
        export_id = str(UUID(path.split("/")[3]))
        if path.endswith("/status"):
            return httpx.Response(200, json={"status": "FINISHED", "chunks_available": [1, 1]})
        if export_id == ids[0]:
            return httpx.Response(200, json=[
                {"id": ASSET_ID, "hostnames": ["server1"], "tags": [
                    {"key": "AssetOwner", "value": "synthetic"}, {"key": "Host Type", "value": "Server"},
                ]},
                {"id": FOREIGN_ASSET, "hostnames": ["other-host"], "tags": [{"key": "AssetOwner", "value": "other"}]},
                {"id": AMBIGUOUS_ASSET, "hostnames": ["ambiguous-host"], "tags": [
                    {"key": "AssetOwner", "value": "synthetic"}, {"key": "AssetOwner", "value": "other"},
                ]},
            ])
        if export_id == ids[1]:
            return httpx.Response(200, json=[finding, finding, finding | {"asset": {"uuid": FOREIGN_ASSET}},
                                             finding | {"asset": {"uuid": AMBIGUOUS_ASSET}}])
        return httpx.Response(200, json=[])

    monkeypatch.setattr(connections, "provider_client", lambda: httpx.Client(transport=httpx.MockTransport(reply)))
    root = f"/api/vm/connections/{conn.id}"
    op = {"idempotency_key": str(uuid4())}
    response = client.post(root + "/sync", json=op, headers=owner)
    assert response.status_code == 202
    job = db.get(VmIntegrationJob, response.json()["id"])
    for _ in range(3):
        db.refresh(job)
        assert job.status == "queued"
        job.run_after = integration_jobs.now() - timedelta(seconds=1)
        db.commit()
        integration_jobs.run(db, job.id)
    db.refresh(job)
    assert job.status == "succeeded" and job.result["finding_count"] == 1
    assert job.result["asset_count"] == 1
    assert starts == ["/assets/export", "/vulns/export", "/vulns/export"]
    batch = db.get(VmUploadBatch, job.id)
    assert batch.items[0]["chosen_estate_id"] == conn.estate_id
    prefix = f"/api/vm/uploads/batches/{job.id}"
    assert client.get(prefix, headers=foreign).status_code == 404
    grants = f"/api/vm/access/{org['users']['eng'].id}"
    reader = org["h"]["eng"]
    assert client.put(grants, headers=owner, json={"grants": [
        {"estate_id": org["estates"]["RND"], "access": "read"},
    ]}).status_code == 200
    assert client.get(prefix, headers=reader).status_code == 404
    assert client.put(grants, headers=owner, json={"grants": [
        {"estate_id": conn.estate_id, "access": "read"},
    ]}).status_code == 200
    assert client.get(prefix, headers=reader).status_code == 200
    assert client.patch(prefix + "/items/0", headers=owner,
                        json={"chosen_estate_id": org["estates"]["RND"]}).status_code == 409
    if manual_exists:
        weekly(client, owner, str(job.created_at.date()), "corp.csv", base_rows())
        finding_count = db.query(VmFinding).count()
        assert client.post(prefix + "/commit", headers=owner).status_code == 422
        assert db.query(VmUpload).one().file_name == "corp.csv"
        assert db.query(VmFinding).count() == finding_count
        return
    assert client.post(prefix + "/commit", headers=owner).json()["status"] == "saved"
    uploaded = db.query(VmUpload).one()
    assert uploaded.detection["provider_source"]["connection_id"] == conn.id
    record = db.query(VmFinding).one()
    assert record.finding_key == "demo-id" and record.scanner_detail["output"] == "Fixture output"
    assert client.post(root + "/sync", json=op, headers=owner).json()["id"] == job.id
    assert len(starts) == 3


def test_tenable_rate_limit_respects_retry_after_without_returning_body():
    from app.services.vm.tenable_integration import _json

    with httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(429, headers={"Retry-After": "95"}, text="Provider-only detail")
    )) as client:
        with pytest.raises(integration_jobs.SyncRetry) as error:
            _json(client, "GET", "/vulns/export/status", {})
    assert error.value.delay == 95 and not error.value.pending
