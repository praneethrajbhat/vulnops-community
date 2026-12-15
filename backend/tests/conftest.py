"""Tests use synthetic data and the disposable resources from dev/test.sh."""
import os
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from tests._guard import database_url_problems, sandbox_problems, settings_problems  # noqa: E402

# ── Guard 1: environment, before any application import ──────────────────
_problems = sandbox_problems(os.environ)
_test_url = os.environ.get("TEST_DATABASE_URL", "")
_problems += database_url_problems(_test_url, "TEST_DATABASE_URL") if _test_url else [
    "TEST_DATABASE_URL is not set"
]
if _problems:
    pytest.exit("Refusing to run tests outside the dev sandbox:\n  - " + "\n  - ".join(_problems),
                returncode=3)

# The application reads DATABASE_URL at import time; point it at the test DB.
os.environ["DATABASE_URL"] = _test_url

from app.config import get_settings  # noqa: E402

get_settings.cache_clear()
_problems = settings_problems(get_settings())
if _problems:
    pytest.exit("Refusing to run tests: unsafe settings:\n  - " + "\n  - ".join(_problems),
                returncode=3)

# ── Application imports (safe now) ────────────────────────────────────────
from sqlalchemy import text  # noqa: E402

import app.models  # noqa: E402,F401  (registers every model)
from app.celery_app import celery  # noqa: E402
from app.database import SessionLocal, engine  # noqa: E402
from app.models.base import Base  # noqa: E402

engine.echo = False
celery.conf.task_always_eager = True
celery.conf.task_eager_propagates = True


@pytest.fixture(scope="session", autouse=True)
def _schema():
    """Build the test schema with the Alembic chain (alembic upgrade head).

    Since P0 batch 2 the chain builds an empty database, so tests run against
    the migration-built schema (closest to production), not model metadata.
    """
    import subprocess

    if os.environ.get("VULNOPS_UNIT_TESTS") == "1":
        yield
        return

    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    r = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=str(BACKEND),
                       env=dict(os.environ), capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        pytest.exit("alembic upgrade head failed on vulnops_test:\n" + r.stderr[-3000:], returncode=3)
    yield
    engine.dispose()


@pytest.fixture(autouse=True)
def _clean_tables():
    yield
    if os.environ.get("VULNOPS_UNIT_TESTS") == "1":
        return
    names = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))


@pytest.fixture
def db():
    if os.environ.get("VULNOPS_UNIT_TESTS") == "1":
        pytest.skip("requires disposable PostgreSQL")
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    # Simulate the Nginx hop: requests arrive from 127.0.0.1.
    with TestClient(app, client=("127.0.0.1", 50000)) as c:
        yield c


_REMOVED_TESTS = {
    "test_batch3a_authorization.py": {
        "test_finding_feedback_cross_tenant_is_404",
        "test_script_feedback_cross_tenant_is_404_even_for_other_superadmin",
        "test_feedback_patch_scoped_by_finding_after_regeneration",
        "test_generate_rejects_foreign_feedback_script",
        "test_feedback_context_is_tenant_scoped",
        "test_job_kind_is_not_interchangeable",
        "test_job_polling_requires_auth_and_same_tenant",
        "test_intel_generate_requires_admin",
    },
    "test_batch3b_auth_state_machine.py": {"test_legacy_plaintext_secret_still_works_and_script_migrates_it"},
    "test_batch3c_script_files.py": {"test_generator_always_passes_tenant_to_disk_writes"},
    "test_batch4_remaining_p0.py": {
        "test_threatintel_lookup_off_without_url",
        "test_threatintel_lookup_uses_env_url_read_only",
        "test_crawler_uses_safe_fetch_and_stores_generic_error",
        "test_script_download_with_hostile_name_has_safe_header",
        "test_file_audit_script_classifies_and_only_removes_dead_files",
    },
    "test_sweep1_remediation.py": {
        "test_c6_dispatcher_never_schedules_long_etas",
        "test_c6_duplicate_delivery_does_not_regenerate",
        "test_n3_no_platform_ai_key_fallback",
        "test_n1_geo_lookup_skips_non_public_and_invalid",
        "test_n5_map_vulns_is_deduplicated",
        "test_intel_source_url_must_be_http",
    },
}
_REMOVED_MODULES = {
    "test_batch3e_restore_containment.py": "Web backup and restore routes removed",
    "test_customer_reset.py": "Enterprise reset API removed",
    "test_migrations_on_production_schema.py": "Production schema evidence is outside the Community Edition test scope",
    "test_schema_evidence_loader.py": "Production schema loader removed",
}


def pytest_collection_modifyitems(items):
    for item in items:
        filename = item.path.name
        if filename in _REMOVED_MODULES:
            item.add_marker(pytest.mark.skip(reason=_REMOVED_MODULES[filename]))
        elif item.originalname in _REMOVED_TESTS.get(filename, ()):
            item.add_marker(pytest.mark.skip(reason="Removed feature or historical operator procedure"))
