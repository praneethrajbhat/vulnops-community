"""Durable sync lifecycle with mock adapters and no external traffic."""
from datetime import timedelta
from uuid import uuid4
import pytest

from app.database import SessionLocal
from app.models.user import User, UserRole
from app.models.vm import VmConnection, VmIntegrationJob
from app.services.vm import connections, integration_jobs

ROOT = "/api/vm/connections"


def _connection(db, org):
    conn = VmConnection(id=str(uuid4()), tenant_id=org["tenant"].id, estate_id=org["estates"]["CORP"],
                        provider="tenable", source_account="synthetic", name="Sync fixture",
                        version=1, enabled=True, last_test_status="ok", provider_mapping={"asset_owner": "synthetic"})
    conn.encrypted_credentials = connections.seal(conn, {"access_key": "dummy-a", "secret_key": "dummy-s"})
    db.add(conn)
    db.commit()
    return conn


def test_sync_lifecycle_scope_and_idempotency(client, db, org, monkeypatch):
    conn = _connection(db, org)
    owner, reader, foreign = (org["h"][role] for role in ("admin", "eng", "other"))
    path = f"{ROOT}/{conn.id}"
    calls = []

    def adapter(binding, secrets):
        assert binding["tenant_id"] == org["tenant"].id and binding["estate_id"] == org["estates"]["CORP"]
        assert secrets["secret_key"] == "dummy-s"
        calls.append(binding["id"])
        return integration_jobs.SyncResult({"count": 2}, {"cursor": "synthetic-position"})

    monkeypatch.setitem(integration_jobs.ADAPTERS, "tenable", adapter)
    body = {"idempotency_key": str(uuid4())}
    for auth, status in ((reader, 403), (foreign, 404)):
        assert client.get(path + "/jobs", headers=auth).status_code == status
        assert client.post(path + "/sync", headers=auth, json=body).status_code == status
    assert client.put(path + "/schedule", headers=owner, json={"minutes": 60}).status_code == 409
    for _ in range(2):
        result = client.post(path + "/sync", json=body, headers=owner)
        assert result.status_code == 202 and result.json()["status"] in ("queued", "succeeded")
    assert len(calls) == 1
    job, = client.get(path + "/jobs", headers=owner).json()["jobs"]
    assert job["result"] == {"source": "tenable", "count": 2} and job["progress"] == 100
    db.refresh(conn)
    assert conn.sync_cursor == {"cursor": "synthetic-position"}


def test_retry_and_revocation_before_save(db, org, monkeypatch):
    conn = _connection(db, org)
    actor = org["users"]["admin"].id
    calls = []

    def adapter(binding, secrets):
        calls.append(binding["id"])
        if len(calls) == 1:
            raise integration_jobs.SyncRetry(15)
        with SessionLocal() as independent:
            user = independent.get(User, actor)
            user.role = UserRole.TENANT_USER
            independent.commit()
        return integration_jobs.SyncResult({"count": 5}, {"cursor": "must-not-be-saved"})

    monkeypatch.setitem(integration_jobs.ADAPTERS, "tenable", adapter)
    job, _ = integration_jobs.enqueue(db, conn, actor, str(uuid4()), "manual")
    jid = job.id
    db.commit()
    integration_jobs.run(db, jid)
    db.refresh(job)
    assert job.status == "queued" and job.attempt == 1
    job.run_after = integration_jobs.now() - timedelta(seconds=1)
    db.commit()
    assert jid in integration_jobs.collect_dispatch(db)
    integration_jobs.run(db, jid)
    db.refresh(job)
    db.refresh(conn)
    assert job.status == "failed" and job.error == "Authorization or connection changed"
    assert job.result is None and conn.sync_cursor is None and len(calls) == 2


def test_worker_lease_recovery_and_connection_generation(db, org, monkeypatch):
    conn = _connection(db, org)
    monkeypatch.setitem(integration_jobs.ADAPTERS, "tenable", lambda *_: pytest.fail("revoked job ran"))
    job, _ = integration_jobs.enqueue(db, conn, org["users"]["admin"].id, str(uuid4()), "manual")
    jid = job.id
    job.status = "running"
    job.attempt = 1
    job.lease_until = integration_jobs.now() - timedelta(seconds=1)
    conn.generation += 1
    db.commit()
    assert jid in integration_jobs.collect_dispatch(db)
    integration_jobs.run(db, jid)
    assert db.get(VmIntegrationJob, jid).status == "failed"


def test_schedule_enqueues_one_job_when_due(client, db, org, monkeypatch):
    conn = _connection(db, org)
    monkeypatch.setattr(integration_jobs.get_settings(), "VM_INTEGRATIONS_SCHEDULE_ENABLED", True)
    monkeypatch.setitem(integration_jobs.ADAPTERS, "tenable",
                        lambda *_: integration_jobs.SyncResult({"scheduled_fixture": True}))
    path = f"{ROOT}/{conn.id}/schedule"
    assert client.put(path, headers=org["h"]["admin"], json={"minutes": 60}).status_code == 200
    db.refresh(conn)
    conn.next_sync_at = integration_jobs.now() - timedelta(seconds=1)
    db.commit()
    ids = integration_jobs.collect_dispatch(db)
    assert len(ids) == 1
    assert integration_jobs.collect_dispatch(db) == ids
    integration_jobs.run(db, ids[0])
    job = db.get(VmIntegrationJob, ids[0])
    assert job.source == "scheduled" and job.status == "succeeded"
