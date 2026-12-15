"""
Job ownership records (P0 S02).

Celery task IDs used to be pollable by anyone. When a job is dispatched we
record {tenant_id, user_id, kind} under the task id in the app's own Redis
(the Celery result backend), and the polling endpoints only answer callers
from the same tenant. Unknown or foreign job IDs return 404.
"""
import json
from typing import Optional

from app.celery_app import celery

_PREFIX = "vulnops:job-owner:"
_TTL_SECONDS = 24 * 3600


def _client():
    return celery.backend.client


def record(job_id: str, tenant_id: str, user_id: str, kind: str) -> None:
    _client().set(_PREFIX + job_id,
                  json.dumps({"tenant_id": tenant_id, "user_id": user_id, "kind": kind}),
                  ex=_TTL_SECONDS)


def owner(job_id: str) -> Optional[dict]:
    raw = _client().get(_PREFIX + job_id)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def is_visible(job_id: str, tenant_id: str, kind: str) -> bool:
    o = owner(job_id)
    return bool(o) and o.get("tenant_id") == tenant_id and o.get("kind") == kind


_INFLIGHT = "vulnops:inflight:"


def claim_inflight(kind: str, tenant_id: str, ttl_seconds: int) -> bool:
    """One running job of `kind` per organisation: True if claimed, False if one is in flight."""
    return bool(_client().set(f"{_INFLIGHT}{kind}:{tenant_id}", "1", nx=True, ex=ttl_seconds))
