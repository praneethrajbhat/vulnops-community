"""Pending migrations applied to the VERIFIED production schema (dev only).

Uses a sanitised, read-only schema-only capture of production from var/evidence,
loaded into the scratch database vulnops_prodschema,
stamped at the production revision and seeded with synthetic rows shaped like
production's data. Skips if the evidence file is absent.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import psycopg2

BACKEND = Path(__file__).resolve().parents[1]
DEV_ROOT = BACKEND.parent
EVIDENCE = DEV_ROOT / "var" / "evidence" / "vulnops_schema_only.sql"
RUN = DEV_ROOT / "var" / "run"
sys.path.insert(0, str(DEV_ROOT / "dev"))
import schema_snapshot  # noqa: E402

from tests.test_migrations import PENDING_REVISIONS, PRODUCTION_HEAD  # noqa: E402

pytestmark = [pytest.mark.migration,
              pytest.mark.skipif(not EVIDENCE.exists(), reason="production schema evidence absent")]

TENANT = "00000000-0000-0000-0000-000000000001"


def _sql(stmts, fetch=None):
    conn = psycopg2.connect(dbname="vulnops_prodschema", host=str(RUN))
    conn.autocommit = True
    with conn.cursor() as c:
        for s, args in stmts:
            c.execute(s, args)
        out = c.fetchall() if fetch else None
    conn.close()
    return out


def _alembic(*args, db="vulnops_prodschema"):
    url = os.environ["TEST_DATABASE_URL"].replace("vulnops_test", db)
    env = dict(os.environ, DATABASE_URL=url, ALEMBIC_TARGET_ALLOW=db)
    r = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=str(BACKEND), env=env,
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
    return r


@pytest.fixture
def prod_db(tmp_path_factory):
    out = tmp_path_factory.mktemp("p") / "prod.json"
    r = subprocess.run([str(DEV_ROOT / "dev" / "load_prod_schema.sh"), str(EVIDENCE), str(out)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    prod_snapshot = json.loads(out.read_text())
    user = ("INSERT INTO users (id,email,hashed_password,full_name,role,is_active,tenant_id,"
            "failed_login_count,must_change_password,totp_enabled,totp_required,remember_device_token,"
            "remember_device_until,created_at,updated_at) VALUES (%s,%s,'x',%s,%s,true,%s,0,false,false,false,"
            "%s, now() + interval '30 days', now(), now())")
    tr = ("INSERT INTO vuln_tracker (id,tenant_id,plugin_name,assigned_to,status,risk_register,created_at,"
          "updated_at) VALUES (%s,%s,'Synthetic',%s,'Open',false,now(),now())")
    _sql([
        ("INSERT INTO alembic_version (version_num) VALUES (%s)", (PRODUCTION_HEAD,)),
        ("INSERT INTO tenants (id,name,slug,is_active,csv_retention_days,created_at,updated_at) "
         "VALUES (%s,'Synthetic','synthetic',true,30,now(),now())", (TENANT,)),
        (user, ("u-super", "super@platform.example", "Platform Admin", "SUPERADMIN", None, "remember-me-1")),
        (user, ("u-eng", "eng@alpha.example", "Alex Engineer", "TENANT_USER", TENANT, None)),
        (user, ("u-dup1", "dup1@alpha.example", "Sam Same", "TENANT_USER", TENANT, None)),
        (user, ("u-dup2", "dup2@alpha.example", "Sam Same", "TENANT_ADMIN", TENANT, None)),
        (tr, ("t-name", TENANT, "  alex engineer ")),        # name match (case/space-insensitive)
        (tr, ("t-email", TENANT, "SUPER@platform.example")), # email match, tenant-less user
        (tr, ("t-dup", TENANT, "Sam Same")),                 # ambiguous -> NULL
        (tr, ("t-none", TENANT, "Nobody Here")),             # unmatched -> NULL
        (tr, ("t-empty", TENANT, None)),
    ])
    return prod_snapshot


def test_pending_migrations_apply_to_production_schema(prod_db):
    """Apply exactly the pending revisions and preserve the seeded legacy rows."""
    q = [("SELECT id, assigned_user_id, status FROM vuln_tracker ORDER BY id", None)]
    uq = [("SELECT id, email, token_version, totp_enabled FROM users ORDER BY id", None)]
    before, ubefore = _sql(q, fetch=True), _sql(uq, fetch=True)
    r = _alembic("upgrade", "head")
    ran = [l.split("-> ")[1].split(",")[0] for l in r.stderr.splitlines() if "Running upgrade" in l]
    assert ran == PENDING_REVISIONS
    assert _sql(q, fetch=True) == before and len(before) == 5
    assert _sql(uq, fetch=True) == ubefore


def test_upgraded_production_schema_equals_fresh_install_at_head(prod_db):
    _alembic("upgrade", "head")
    upgraded = schema_snapshot.snapshot("vulnops_prodschema")
    conn = psycopg2.connect(dbname="vulnops_migtest", host=str(RUN))
    conn.autocommit = True
    with conn.cursor() as c:
        c.execute("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;")
    conn.close()
    _alembic("upgrade", "head", db="vulnops_migtest")
    fresh = schema_snapshot.snapshot("vulnops_migtest")
    assert schema_snapshot.diff(upgraded, fresh) == []


def test_existing_rows_survive_and_downgrade_restores_production_schema(prod_db):
    """Dev-only rehearsal: never downgrade production."""
    _alembic("upgrade", "head")
    n = _sql([("SELECT count(*) FROM vuln_tracker", None)], fetch=True)[0][0]
    assert n == 5
    _alembic("downgrade", PRODUCTION_HEAD)
    assert schema_snapshot.diff(prod_db, schema_snapshot.snapshot("vulnops_prodschema")) == []
    assert _sql([("SELECT count(*) FROM vuln_tracker", None)], fetch=True)[0][0] == 5
