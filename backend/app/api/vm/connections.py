"""Administrative connection metadata and write-only provider credentials."""
import re
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from app.config import get_settings
from app.models.vm import VmConnection
from app.services.vm import connections
from app.services.vm.scope import VmCtx, vm_context

def require_standard_mode():
    if get_settings().APP_MODE != "standard":
        raise HTTPException(403, "Integrations are disabled in demo mode")


router = APIRouter(prefix="/connections", tags=["Vulnerability Manager"],
                   dependencies=[Depends(require_standard_mode)])


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    access_key: SecretStr | None = Field(None, max_length=512)
    secret_key: SecretStr | None = Field(None, max_length=512)
    client_id: UUID | None = None
    client_secret: SecretStr | None = Field(None, max_length=2048)


class ConnectionIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, hide_input_in_errors=True)

    provider: Literal["tenable", "intune"]
    estate_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120, pattern=r"^[^\x00]*$")
    source_account: str = Field(min_length=1, max_length=120, pattern=r"^[^\x00]*$")
    credentials: Credentials


class StateChange(BaseModel):
    enabled: bool


async def _payload(request: Request, model):
    raw = bytearray()
    async for chunk in request.stream():
        if len(chunk) + len(raw) > 16384:
            raise HTTPException(413, "Connection request is too large")
        raw.extend(chunk)
    try:
        return model.model_validate_json(raw)
    except ValidationError:
        raise HTTPException(422, "Invalid connection parameters") from None


def _secrets(provider, form):
    if provider == "tenable":
        access = form.access_key.get_secret_value() if form.access_key else ""
        secret = form.secret_key.get_secret_value() if form.secret_key else ""
        if not (re.fullmatch(r"[A-Za-z0-9._-]+", access) and re.fullmatch(r"[A-Za-z0-9._-]+", secret)):
            raise HTTPException(422, "Provide valid Tenable access and secret keys")
        return {"access_key": access, "secret_key": secret}
    secret = form.client_secret.get_secret_value() if form.client_secret else ""
    if not form.client_id or not secret or "\x00" in secret:
        raise HTTPException(422, "Provide an Entra application ID and client secret")
    return {"client_id": str(form.client_id), "client_secret": secret}


def _out(conn):
    from app.services.vm import integration_jobs

    return {"id": conn.id, "estate_id": conn.estate_id, "provider": conn.provider, "name": conn.name,
            "source_account": conn.source_account, "enabled": conn.enabled, "last_test_at": conn.last_test_at,
            "last_test_status": conn.last_test_status, "schedule_minutes": conn.schedule_minutes,
            "sync_supported": conn.provider in integration_jobs.ADAPTERS,
            "provider_mapping": conn.provider_mapping or {}}


def _connection(ctx, connection_id, *, lock=False):
    ctx.require_admin()
    visible = [estate.id for estate in ctx.estates]
    query = ctx.db.query(VmConnection).filter(VmConnection.id == connection_id, VmConnection.tenant_id == ctx.tenant_id,
                                               VmConnection.estate_id.in_(visible))
    conn = (query.with_for_update() if lock else query).first()
    if conn is None:
        raise HTTPException(404, "Connection not found")
    ctx.by_id(conn.estate_id, write=True)
    return conn


def _seal(conn, credentials):
    values = _secrets(conn.provider, credentials)
    try:
        conn.encrypted_credentials = connections.seal(conn, values)
    except ValueError:
        raise HTTPException(503, "Connection encryption is unavailable") from None


@router.get("")
def list_connections(response: Response, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    response.headers["Cache-Control"] = "private, no-store"
    rows = ctx.db.query(VmConnection).filter(
        VmConnection.tenant_id == ctx.tenant_id, VmConnection.estate_id.in_([e.id for e in ctx.estates]))
    return {"connections": [_out(row) for row in rows.order_by(VmConnection.name, VmConnection.id)]}


@router.post("", status_code=201)
async def create_connection(request: Request, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    payload = await _payload(request, ConnectionIn)
    estate = ctx.by_id(payload.estate_id, write=True)
    account = payload.source_account
    if payload.provider == "intune":
        try:
            account = str(UUID(account))
        except ValueError:
            raise HTTPException(422, "Enter the Entra directory tenant ID") from None
    conn = VmConnection(id=str(uuid4()), tenant_id=ctx.tenant_id, estate_id=estate.id,
                        provider=payload.provider, name=payload.name, source_account=account, version=1, enabled=False)
    _seal(conn, payload.credentials)
    ctx.db.add(conn)
    ctx.log("vm_connection", conn.id, "Created connection", provider=conn.provider, estate=estate.code)
    try:
        ctx.db.commit()
    except IntegrityError:
        ctx.db.rollback()
        raise HTTPException(409, "A connection with this name already exists for the estate") from None
    return _out(conn)


@router.put("/{connection_id}/credentials")
async def rotate_credentials(connection_id: str, request: Request, ctx: VmCtx = Depends(vm_context)):
    ctx.require_admin()
    credentials = await _payload(request, Credentials)
    conn = _connection(ctx, connection_id, lock=True)
    conn.version += 1
    conn.generation += 1
    conn.enabled = False
    conn.last_test_status = conn.last_test_at = None
    _seal(conn, credentials)
    ctx.log("vm_connection", conn.id, "Rotated connection credentials")
    ctx.db.commit()
    return _out(conn)


@router.patch("/{connection_id}")
def change_state(connection_id: str, body: StateChange, ctx: VmCtx = Depends(vm_context)):
    conn = _connection(ctx, connection_id, lock=True)
    if body.enabled and conn.last_test_status != "ok":
        raise HTTPException(409, "Test the current credentials before enabling")
    if conn.enabled != body.enabled:
        conn.generation += 1
        conn.enabled = body.enabled
        ctx.log("vm_connection", conn.id, "Enabled connection" if body.enabled else "Disabled connection")
        ctx.db.commit()
    return _out(conn)


@router.post("/{connection_id}/test")
async def test_connection(connection_id: str, ctx: VmCtx = Depends(vm_context)):
    conn = _connection(ctx, connection_id, lock=True)
    now = datetime.now(timezone.utc)
    if conn.last_test_at and now - conn.last_test_at < timedelta(seconds=10):
        raise HTTPException(429, "Wait before testing this connection again")
    try:
        values = connections.unseal(conn)
    except (InvalidTag, TypeError, ValueError):
        raise HTTPException(503, "Connection credentials are unavailable") from None
    conn.last_test_status = await run_in_threadpool(connections.check, conn, values)
    conn.last_test_at = now
    if conn.enabled and conn.last_test_status == "denied":
        conn.enabled = False
        conn.generation += 1
    ctx.log("vm_connection", conn.id, "Tested connection", result=conn.last_test_status)
    ctx.db.commit()
    return {"status": conn.last_test_status}


class SyncRequest(BaseModel):
    idempotency_key: UUID


class ScheduleRequest(BaseModel):
    minutes: int | None = Field(None, ge=60, le=10080)


@router.get("/{connection_id}/jobs")
def connection_jobs(connection_id: str, response: Response, ctx: VmCtx = Depends(vm_context)):
    from app.models.vm import VmIntegrationJob
    from app.services.vm import integration_jobs

    conn = _connection(ctx, connection_id)
    response.headers["Cache-Control"] = "private, no-store"
    rows = (ctx.db.query(VmIntegrationJob).filter_by(connection_id=conn.id, tenant_id=ctx.tenant_id, estate_id=conn.estate_id)
            .order_by(VmIntegrationJob.created_at.desc()).limit(50))
    return {"jobs": [integration_jobs.serialize(row) for row in rows]}


@router.post("/{connection_id}/sync", status_code=202)
def request_sync(connection_id: str, body: SyncRequest, ctx: VmCtx = Depends(vm_context)):
    from app.services.vm import integration_jobs
    from app.tasks.vm_integration_tasks import run_integration
    from kombu.exceptions import OperationalError

    conn = _connection(ctx, connection_id, lock=True)
    job, added = integration_jobs.enqueue(ctx.db, conn, ctx.user.id, str(body.idempotency_key), "manual")
    if added:
        ctx.log("vm_connection", conn.id, "Requested synchronization", job_id=job.id)
        ctx.db.commit()
        try:
            run_integration.delay(job.id)
        except OperationalError:
            # The durable queued record is recovered by the dispatcher.
            pass
    return integration_jobs.serialize(job)


@router.put("/{connection_id}/schedule")
def set_schedule(connection_id: str, body: ScheduleRequest, ctx: VmCtx = Depends(vm_context)):
    from app.config import get_settings
    from app.services.vm import integration_jobs

    conn = _connection(ctx, connection_id, lock=True)
    if body.minutes and not get_settings().VM_INTEGRATIONS_SCHEDULE_ENABLED:
        raise HTTPException(409, "Scheduled synchronization is disabled")
    if body.minutes and (not conn.enabled or not integration_jobs.is_mapped(conn)):
        raise HTTPException(409, "Enable a supported connection before scheduling synchronization")
    conn.schedule_minutes = body.minutes
    conn.schedule_actor = ctx.user.id if body.minutes else None
    conn.next_sync_at = integration_jobs.now() + timedelta(minutes=body.minutes) if body.minutes else None
    ctx.log("vm_connection", conn.id, "Updated synchronization schedule", minutes=body.minutes)
    ctx.db.commit()
    return _out(conn)


class TenableMappingIn(BaseModel):
    asset_owner: str = Field(min_length=1, max_length=120, pattern=r"^[^\x00]*$")


def _account_connections(ctx, conn):
    return ctx.db.query(VmConnection).filter(
        VmConnection.tenant_id == ctx.tenant_id, VmConnection.provider == conn.provider,
        func.lower(VmConnection.source_account) == conn.source_account.lower(),
    ).order_by(VmConnection.id).with_for_update().all()


@router.put("/{connection_id}/tenable-mapping")
def set_tenable_mapping(connection_id: str, body: TenableMappingIn, ctx: VmCtx = Depends(vm_context)):
    snapshot = _connection(ctx, connection_id)
    asset_owner = body.asset_owner.strip()
    if snapshot.provider != "tenable" or not asset_owner:
        raise HTTPException(422, "Choose a Tenable connection and enter an AssetOwner value")
    bound = _account_connections(ctx, snapshot)
    conn = _connection(ctx, connection_id, lock=True)
    if any(other.estate_id != conn.estate_id
           and str((other.provider_mapping or {}).get("asset_owner") or "").casefold() == asset_owner.casefold()
           for other in bound):
        raise HTTPException(409, "That AssetOwner mapping overlaps another estate")
    wanted = {"asset_owner": asset_owner}
    if conn.provider_mapping != wanted:
        conn.provider_mapping = wanted
        conn.generation += 1
        conn.sync_cursor = None
        ctx.log("vm_connection", conn.id, "Updated Tenable estate mapping")
        ctx.db.commit()
    return _out(conn)


class IntuneMappingIn(BaseModel):
    device_prefix: str = Field("", max_length=120, pattern=r"^[a-zA-Z0-9_.-]*$")
    dedicated_directory: bool = False


@router.put("/{connection_id}/intune-mapping")
def set_intune_mapping(connection_id: str, body: IntuneMappingIn, ctx: VmCtx = Depends(vm_context)):
    snapshot = _connection(ctx, connection_id)
    if snapshot.provider != "intune" or bool(body.device_prefix) == body.dedicated_directory:
        raise HTTPException(422, "Set either a device name prefix or a dedicated directory")
    bound = _account_connections(ctx, snapshot)
    conn = _connection(ctx, connection_id, lock=True)
    seen = [other.provider_mapping for other in bound if other.estate_id != conn.estate_id and other.provider_mapping]
    prefix = body.device_prefix.casefold()
    for existing in seen:
        previous = str(existing.get("device_prefix") or "")
        if (body.dedicated_directory or existing.get("dedicated_directory")
                or (previous and (prefix.startswith(previous) or previous.startswith(prefix)))):
            raise HTTPException(409, "That directory mapping overlaps another estate")
    wanted = {"device_prefix": prefix, "dedicated_directory": body.dedicated_directory}
    if conn.provider_mapping != wanted:
        conn.provider_mapping = wanted
        conn.generation += 1
        conn.sync_cursor = None
        ctx.log("vm_connection", conn.id, "Updated Intune estate mapping")
        ctx.db.commit()
    return _out(conn)
