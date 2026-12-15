"""Durable, actor-bound sync jobs. Database state is authoritative across retries."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable
from uuid import NAMESPACE_URL, uuid5

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.config import get_settings
from app.dependencies import get_effective_tenant_id
from app.models.tenant import Tenant
from app.models.user import User
from app.models.vm import ClientEstate, VmConnection, VmIntegrationJob
from app.services.authz import is_admin
from app.services.vm import connections

ACTIVE = ("queued", "running")
MAX_ATTEMPTS = 3
LEASE = timedelta(minutes=3)


class SyncRetry(Exception):
    def __init__(self, delay=30, *, checkpoint=None, pending=False):
        self.delay = max(15, min(300, delay))
        self.checkpoint = checkpoint
        self.pending = pending


@dataclass
class SyncResult:
    summary: dict
    cursor: dict | None = None
    save: Callable[[Session, VmIntegrationJob], dict] | None = None


def _tenable(binding, secrets):
    from app.services.vm.tenable_integration import sync
    return sync(binding, secrets)


def _intune(binding, secrets):
    from app.services.vm.intune_integration import sync
    return sync(binding, secrets)


ADAPTERS: dict[str, Callable] = {"tenable": _tenable, "intune": _intune}


def is_mapped(conn):
    mapping = conn.provider_mapping or {}
    if conn.provider == "tenable":
        return bool(mapping.get("asset_owner"))
    if conn.provider == "intune":
        return bool(mapping.get("device_prefix") or mapping.get("dedicated_directory") is True)
    return conn.provider in ADAPTERS


def now():
    return datetime.now(timezone.utc)


def _job_query(db, conn):
    return db.query(VmIntegrationJob).filter_by(connection_id=conn.id, tenant_id=conn.tenant_id, estate_id=conn.estate_id)


def enqueue(db, conn, actor_id, key, source):
    if get_settings().APP_MODE != "standard":
        raise HTTPException(403, "Integrations are disabled in demo mode")
    existing = _job_query(db, conn).filter_by(idempotency_key=key).first()
    if existing:
        return existing, False
    if not conn.enabled or conn.last_test_status != "ok":
        raise HTTPException(409, "Connection credentials must be tested and enabled")
    if conn.provider not in ADAPTERS:
        raise HTTPException(409, "Synchronization is unavailable for this provider")
    if not is_mapped(conn):
        raise HTTPException(409, "Configure the provider estate mapping before synchronization")
    if _job_query(db, conn).filter(VmIntegrationJob.status.in_(ACTIVE)).first():
        raise HTTPException(409, "A sync is already queued or running")
    job = VmIntegrationJob(tenant_id=conn.tenant_id, estate_id=conn.estate_id, connection_id=conn.id,
                           actor_id=actor_id, idempotency_key=key, generation=conn.generation,
                           status="queued", source=source, run_after=now())
    db.add(job)
    db.flush()
    return job, True


def _authorized(db, conn, job, *, lock_scope=False):
    if not (conn.enabled and conn.last_test_status == "ok" and conn.generation == job.generation):
        return False
    tenant = db.get(Tenant, conn.tenant_id, populate_existing=True, with_for_update=lock_scope)
    estate = db.get(ClientEstate, conn.estate_id, populate_existing=True, with_for_update=lock_scope)
    user = db.get(User, job.actor_id, populate_existing=True, with_for_update=lock_scope) if job.actor_id else None
    if not (tenant and tenant.is_active and not tenant.archived_at and (tenant.features or {}).get("vm")
            and estate and estate.is_active and estate.tenant_id == conn.tenant_id and user and user.is_active
            and is_admin(user) and not user.must_change_password and (not user.totp_required or user.totp_enabled)
            and (not user.locked_until or user.locked_until <= now())):
        return False
    if job.source == "scheduled" and (not get_settings().VM_INTEGRATIONS_SCHEDULE_ENABLED
                                     or not conn.schedule_minutes or conn.schedule_actor != job.actor_id):
        return False
    try:
        return get_effective_tenant_id(user) == conn.tenant_id
    except HTTPException:
        return False


def _locked_job(db, job_id):
    snapshot = db.get(VmIntegrationJob, job_id)
    if snapshot is None:
        return None, None
    conn = (db.query(VmConnection).filter_by(id=snapshot.connection_id, tenant_id=snapshot.tenant_id,
                                            estate_id=snapshot.estate_id).with_for_update().first())
    if conn is None:
        return None, None
    return conn, _job_query(db, conn).filter_by(id=job_id).populate_existing().with_for_update().first()


def _fail(job, code):
    job.status, job.error, job.lease_until = "failed", code, None


def run(db, job_id):
    if get_settings().APP_MODE != "standard":
        return
    conn, job = _locked_job(db, job_id)
    if job is None or job.status != "queued" or job.run_after > now():
        return
    adapter = ADAPTERS.get(conn.provider)
    if not adapter or not _authorized(db, conn, job):
        _fail(job, "Authorization or connection changed")
        db.commit()
        return

    job.attempt += 1
    attempt = job.attempt
    job.status, job.progress, job.lease_until = "running", 10, now() + LEASE
    # Hold no database transaction or row lock while calling the provider.
    info = {"id": conn.id, "tenant_id": conn.tenant_id, "estate_id": conn.estate_id,
            "source_account": conn.source_account, "cursor": conn.sync_cursor or {},
            "mapping": conn.provider_mapping or {}, "checkpoint": job.provider_checkpoint or {},
            "week_ending": job.created_at.date()}
    try:
        secrets = connections.unseal(conn)
    except Exception:
        _fail(job, "Credential storage is unavailable")
        db.commit()
        return
    db.commit()
    result, retry = None, None
    try:
        result = adapter(info, secrets)
    except SyncRetry as error:
        retry = error
    except Exception:
        # Provider errors and bodies may contain credentials or customer data.
        pass
    finally:
        del secrets

    conn, job = _locked_job(db, job_id)
    if not job or job.attempt != attempt or job.status != "running":
        return
    if not _authorized(db, conn, job, lock_scope=True):
        _fail(job, "Authorization or connection changed")
    elif retry is not None:
        if not retry.pending:
            job.failure_count += 1
        if job.failure_count >= MAX_ATTEMPTS or now() - job.created_at >= timedelta(minutes=35):
            _fail(job, "Provider sync expired or retry limit reached")
        else:
            if retry.checkpoint is not None:
                job.provider_checkpoint = retry.checkpoint
            job.status, job.run_after, job.lease_until = "queued", now() + timedelta(seconds=retry.delay), None
            job.error = "Waiting for export" if retry.pending else "Provider retry scheduled"
            job.progress = min(80, 10 + 15 * len(job.provider_checkpoint or {}))
    elif result is None:
        _fail(job, "Provider sync failed")
    else:
        try:
            saved = result.save(db, job) if result.save is not None else {}
            job.result = {"source": conn.provider, **result.summary, **saved}
            if result.cursor is not None:
                conn.sync_cursor = result.cursor
            job.status, job.progress, job.error, job.lease_until = "succeeded", 100, None, None
            job.provider_checkpoint = None
            db.commit()
        except Exception:
            db.rollback()
            _, job = _locked_job(db, job_id)
            if job and job.status == "running" and job.attempt == attempt:
                _fail(job, "Sync result could not be saved")
                db.commit()
        return
    db.commit()


def collect_dispatch(db):
    """Recover stale work and enqueue due schedules in a bounded batch."""
    if get_settings().APP_MODE != "standard":
        return []
    stamp = now()
    stale = (db.query(VmIntegrationJob).filter(VmIntegrationJob.status == "running",
                                               VmIntegrationJob.lease_until <= stamp)
             .limit(100).with_for_update(skip_locked=True).all())
    for job in stale:
        job.failure_count += 1
        if job.failure_count >= MAX_ATTEMPTS:
            _fail(job, "Worker lease expired")
        else:
            job.status, job.run_after, job.lease_until = "queued", stamp, None
    db.commit()
    if get_settings().VM_INTEGRATIONS_SCHEDULE_ENABLED:
        due = (db.query(VmConnection).join(Tenant, Tenant.id == VmConnection.tenant_id)
               .filter(Tenant.is_active.is_(True), Tenant.archived_at.is_(None), VmConnection.enabled.is_(True),
                       VmConnection.schedule_minutes.isnot(None), VmConnection.next_sync_at <= stamp)
               .order_by(VmConnection.next_sync_at).limit(50).with_for_update(of=VmConnection, skip_locked=True).all())
        for conn in due:
            key = str(uuid5(NAMESPACE_URL, f"{conn.id}:{conn.next_sync_at.isoformat()}"))
            conn.next_sync_at = stamp + timedelta(minutes=conn.schedule_minutes)
            try:
                enqueue(db, conn, conn.schedule_actor, key, "scheduled")
            except HTTPException:
                continue
        db.commit()
    ready = (db.query(VmIntegrationJob.id).join(Tenant, Tenant.id == VmIntegrationJob.tenant_id)
             .filter(Tenant.is_active.is_(True), Tenant.archived_at.is_(None), VmIntegrationJob.status == "queued",
                     VmIntegrationJob.run_after <= now())
             .order_by(VmIntegrationJob.run_after).limit(100))
    return [job_id for (job_id,) in ready]


def serialize(job):
    return {"id": job.id, "status": job.status, "attempt": job.attempt, "progress": job.progress,
            "source": job.source, "created_at": job.created_at, "updated_at": job.updated_at,
            "error": job.error, "result": job.result}
