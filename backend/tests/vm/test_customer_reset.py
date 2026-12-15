from datetime import datetime, timezone

from pydantic import SecretStr

from app.config import get_settings
from app.models.admin_audit import AdminAuditLog
from app.models.vm import Risk, VmConnection
from app.models.user import UserRole
from tests.factories import auth_headers, login, make_user
from tests.vm.test_part3_sync_jobs import _connection

ROOT = "/api/platform/customer-reset"


def test_reset_manifest_and_execution_gates(client, db, org, monkeypatch, tmp_path):
    actor = make_user(db, None, UserRole.SUPERADMIN, email="reset@synthetic.example")
    token = login(client, actor.email).json()["access_token"]
    headers = auth_headers(token)
    conn = _connection(db, org)
    conn_id = conn.id
    tenant = org["tenant"]
    request = {"tenant_id": tenant.id, "operation": "integrations"}
    assert client.post(ROOT + "/preview", headers=org["h"]["admin"], json=request).status_code == 403
    for operation in ("scans", "organisations", "workflow", "integrations", "customer-content", "examples"):
        result = client.post(ROOT + "/preview", headers=headers, json=request | {"operation": operation})
        assert result.status_code == 200, result.text
        assert not result.json()["execution_enabled"]
    assert result.json()["manifest"]["retain"]
    preview = client.post(ROOT + "/preview", headers=headers, json=request).json()
    assert preview["manifest"]["database"] == {"vm_connections": 1}
    body = request | {k: preview[k] for k in ("confirmation", "preview_token")}
    assert client.post(ROOT + "/execute", headers=headers, json=body).status_code == 404
    assert db.get(VmConnection, conn_id) is not None

    settings = get_settings()
    key = "synthetic-reset-authorization-only-in-tests"
    monkeypatch.setattr(settings, "CUSTOMER_RESET_ENABLED", True)
    monkeypatch.setattr(settings, "CUSTOMER_RESET_AUTHORIZATION", SecretStr(key))
    monkeypatch.setattr(settings, "BACKUP_DIR", str(tmp_path / "backups"))
    assert client.post(ROOT + "/execute", headers=headers, json=body).status_code == 403
    authorized = headers | {"X-Reset-Authorization": key}
    assert client.post(ROOT + "/execute", headers=authorized, json=body).status_code == 409
    tenant.archived_at = datetime.now(timezone.utc)
    db.commit()
    assert client.post(ROOT + "/execute", headers=authorized, json=body | {"confirmation": "wrong"}).status_code == 422
    result = client.post(ROOT + "/execute", headers=authorized, json=body)
    assert result.status_code == 200, result.text
    db.expire_all()
    assert db.get(VmConnection, conn_id) is None
    assert db.query(AdminAuditLog).filter_by(action="customer-reset", outcome="ok").one().detail["backup"]["bytes"] > 0
    assert client.post(ROOT + "/execute", headers=authorized, json=body).status_code == 409

    target = Risk(tenant_id=tenant.id, risk_code="synthetic-risk", fields={})
    outside = Risk(tenant_id=org["other"].id, risk_code="synthetic-risk", fields={})
    db.add_all([target, outside])
    db.commit()
    target_id, outside_id = target.id, outside.id
    workflow = request | {"operation": "workflow"}
    preview = client.post(ROOT + "/preview", headers=headers, json=workflow).json()
    assert preview["manifest"]["database"] == {"vm_risks": 1}
    result = client.post(ROOT + "/execute", headers=authorized,
                         json=workflow | {k: preview[k] for k in ("confirmation", "preview_token")})
    assert result.status_code == 200, result.text
    db.expire_all()
    assert db.get(Risk, target_id) is None and db.get(Risk, outside_id) is not None


def test_backup_keeps_database_password_out_of_arguments(monkeypatch, tmp_path):
    from pathlib import Path
    from types import SimpleNamespace
    from app.services import org_admin

    seen = []

    def run(argv, *, env, **kwargs):
        password_file = Path(env["PGPASSFILE"])
        assert "synthetic" not in " ".join(argv)
        assert "synthetic" not in str(env)
        assert password_file.read_text() == "*:*:*:*:synthetic\\:credential\n"
        assert password_file.stat().st_mode & 0o777 == 0o600
        seen.append(password_file)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(org_admin.subprocess, "run", run)
    org_admin._dump_database("pg_dump", "postgresql://dummy:synthetic%3Acredential@localhost/demo", tmp_path / "out")
    assert len(seen) == 1 and not seen[0].exists()


def test_scan_file_backup_resume_and_report_cleanup(client, db, org, monkeypatch, tmp_path):
    from app.models.upload import ScanUpload, UploadStatus

    actor = make_user(db, None, UserRole.SUPERADMIN, email="files@synthetic.example")
    settings = get_settings()
    key = "synthetic-reset-authorization-only-in-tests"
    headers = auth_headers(login(client, actor.email).json()["access_token"]) | {"X-Reset-Authorization": key}
    for name, value in {
        "CUSTOMER_RESET_ENABLED": True, "CUSTOMER_RESET_AUTHORIZATION": SecretStr(key),
        "BACKUP_DIR": str(tmp_path / "backups"), "UPLOAD_DIR": str(tmp_path / "uploads"),
        "CUSTOMER_REPORT_DIR": str(tmp_path / "reports"),
    }.items():
        monkeypatch.setattr(settings, name, value)
    tenant = org["tenant"]
    upload = ScanUpload(tenant_id=tenant.id, original_filename="scan.csv", status=UploadStatus.COMPLETED)
    db.add(upload)
    tenant.archived_at = datetime.now(timezone.utc)
    db.commit()
    upload_id = upload.id
    scans = tmp_path / "uploads"
    scans.mkdir()
    filename = scans / f"{upload_id}__scan.csv"
    filename.write_bytes(b"dummy scan")
    foreign = scans / "unrelated.csv"
    foreign.write_bytes(b"preserve")
    report = tmp_path / "reports" / tenant.id / "weekly.xlsx"
    report.parent.mkdir(parents=True)
    report.write_bytes(b"dummy workbook")

    def prepared(operation):
        body = {"tenant_id": tenant.id, "operation": operation}
        result = client.post(ROOT + "/preview", headers=headers, json=body)
        assert result.status_code == 200, result.text
        data = result.json()
        assert data["manifest"]["related_files"] == 1
        assert str(tmp_path) not in result.text
        return body | {k: data[k] for k in ("confirmation", "preview_token")}

    body = prepared("scans")
    remove = reset_files.remove
    def interrupted(*unused):
        raise OSError("temporary failure")
    monkeypatch.setattr(reset_files, "remove", interrupted)
    assert client.post(ROOT + "/execute", headers=headers, json=body).status_code == 409
    db.expire_all()
    assert db.get(ScanUpload, upload_id) is None and filename.exists()
    events = db.query(AdminAuditLog).filter_by(action="customer-reset", outcome="files_pending").all()
    assert len(events) == 1 and events[0].actor_email is None
    pending = client.get(ROOT + "/pending", headers=headers).json()["operations"]
    assert len(pending) == 1 and pending[0]["id"] == events[0].id
    monkeypatch.setattr(reset_files, "remove", remove)
    resume = {"operation_id": pending[0]["id"], "confirmation": f"RESUME {pending[0]['id']}"}
    assert client.post(ROOT + "/resume", headers=headers, json=resume).status_code == 200
    assert client.post(ROOT + "/resume", headers=headers, json=resume).status_code == 200
    assert not filename.exists() and foreign.exists()
    assert client.post(ROOT + "/execute", headers=headers, json=prepared("customer-content")).status_code == 200
    assert not report.exists()


def test_file_plan_rejects_links(client, db, org, monkeypatch, tmp_path):
    actor = make_user(db, None, UserRole.SUPERADMIN, email="links@synthetic.example")
    headers = auth_headers(login(client, actor.email).json()["access_token"])
    tenant = org["tenant"]
    folder = tmp_path / "reports" / tenant.id
    folder.mkdir(parents=True)
    file = tmp_path / "outside"
    file.write_text("outside")
    (folder / "file.xlsx").symlink_to(file)
    monkeypatch.setattr(get_settings(), "CUSTOMER_REPORT_DIR", str(tmp_path / "reports"))
    assert client.post(ROOT + "/preview", headers=headers,
                       json={"tenant_id": tenant.id, "operation": "customer-content"}).status_code == 409
    assert file.read_text() == "outside"


def test_archived_organisation_reset_preserves_platform_admin_and_invalidates_queued_job(client, db, org, monkeypatch, tmp_path):
    import base64
    import json
    from redis import Redis
    from app.celery_app import celery
    from app.models.audit_log import UserAuditLog
    from app.models.tenant import Tenant
    from app.models.user import User
    from app.models.vm import VmIntegrationJob
    from app.services.vm import integration_jobs
    from app.tasks.vm_integration_tasks import run_integration

    actor = make_user(db, None, UserRole.SUPERADMIN, email="queue-reset@synthetic.example")
    key = "synthetic-reset-authorization-only-in-tests"
    settings = get_settings()
    monkeypatch.setattr(settings, "CUSTOMER_RESET_ENABLED", True)
    monkeypatch.setattr(settings, "CUSTOMER_RESET_AUTHORIZATION", SecretStr(key))
    monkeypatch.setattr(settings, "BACKUP_DIR", str(tmp_path / "backup"))
    headers = auth_headers(login(client, actor.email).json()["access_token"]) | {"X-Reset-Authorization": key}
    conn = _connection(db, org)
    tenant_id, foreign_id = org["tenant"].id, org["other"].id
    job, _ = integration_jobs.enqueue(db, conn, org["users"]["admin"].id, "synthetic-job", "manual")
    db.add(UserAuditLog(user_id=org["users"]["admin"].id, action="login_success", detail="dummy private payload"))
    org["tenant"].archived_at = datetime.now(timezone.utc)
    db.commit()
    job_id = job.id
    assert job_id not in integration_jobs.collect_dispatch(db)
    redis = Redis(unix_socket_path="/run/example-test/redis.sock")
    queue = "synthetic-reset-deliveries"
    celery.send_task("vm_integration.run", args=[job_id], queue=queue)
    monkeypatch.setitem(integration_jobs.ADAPTERS, "tenable", lambda *_: (_ for _ in ()).throw(
        AssertionError("Deleted queued job would have reached the provider")))
    request = {"tenant_id": tenant_id, "operation": "organisations"}
    preview = client.post(ROOT + "/preview", headers=headers, json=request).json()
    assert preview["manifest"]["database"]["vm_integration_jobs"] == 1
    response = client.post(ROOT + "/execute", headers=headers,
                           json=request | {k: preview[k] for k in ("confirmation", "preview_token")})
    assert response.status_code == 200, response.text
    db.expire_all()
    assert db.get(Tenant, tenant_id) is None and db.get(Tenant, foreign_id) is not None
    assert db.get(User, actor.id).is_active
    assert db.get(VmIntegrationJob, job_id) is None
    assert not db.query(UserAuditLog).filter_by(detail="dummy private payload").count()
    assert redis.llen(queue) == 1
    envelope = json.loads(redis.lpop(queue))
    arguments, _, _ = json.loads(base64.b64decode(envelope["body"]))
    assert envelope["headers"]["task"] == "vm_integration.run" and arguments == [job_id]
    run_integration(*arguments)


def test_inventory_and_audit_have_separate_retention(client, db, org, monkeypatch, tmp_path):
    from datetime import date
    from app.models.vm import ChangeLog, DeviceExclusion, InventorySource

    actor = make_user(db, None, UserRole.SUPERADMIN, email="audit-reset@synthetic.example")
    settings = get_settings()
    key = "synthetic-reset-authorization-only-in-tests"
    monkeypatch.setattr(settings, "CUSTOMER_RESET_ENABLED", True)
    monkeypatch.setattr(settings, "CUSTOMER_RESET_AUTHORIZATION", SecretStr(key))
    monkeypatch.setattr(settings, "BACKUP_DIR", str(tmp_path / "backup"))
    headers = auth_headers(login(client, actor.email).json()["access_token"]) | {"X-Reset-Authorization": key}
    tenant = org["tenant"]
    tenant.archived_at = datetime.now(timezone.utc)
    entry = {"tenant_id": tenant.id, "estate_id": org["estates"]["CORP"], "device_key": "dummy",
             "effective_on": date(2026, 11, 1)}
    db.add_all([DeviceExclusion(kind=kind, **entry) for kind in ("decommissioned", "keep_out")])
    db.add(InventorySource(tenant_id=tenant.id, kind="master", label="dummy", file_name="dummy.csv"))
    db.add(ChangeLog(tenant_id=tenant.id, entity_type="asset", entity_id="dummy-private-name",
                     action="private action", detail={"private": "sample"}))
    db.commit()
    for operation in ("inventory", "audit"):
        request = {"tenant_id": tenant.id, "operation": operation}
        preview = client.post(ROOT + "/preview", headers=headers, json=request).json()
        response = client.post(ROOT + "/execute", headers=headers,
                               json=request | {k: preview[k] for k in ("confirmation", "preview_token")})
        assert response.status_code == 200, response.text
    db.expire_all()
    assert db.query(DeviceExclusion.kind).filter_by(tenant_id=tenant.id).scalar() == "keep_out"
    event = db.query(ChangeLog).filter_by(tenant_id=tenant.id).one()
    assert event.detail == {} and event.entity_id == "redacted"
