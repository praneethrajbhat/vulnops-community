"""Alembic chain checks (P0 batch 2), run against the scratch database vulnops_migtest.

Background: production applied 34cd5cc9b3fb, 00b6bb99abcb and 45b9db842b5c with
`alembic stamp` only, and created several objects by direct SQL. Batch 2
repaired those three stamped-only bodies so a fresh install reproduces the
production schema. Production (at head 906b2c0d1003) never re-runs them.
"""
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from tests._guard import database_url_problems

BACKEND = Path(__file__).resolve().parents[1]
DEV_ROOT = BACKEND.parent
VERSIONS = BACKEND / "migrations" / "versions"
PRODUCTION_HEAD = "d5f7b9c1e326"  # verified on production in the Part 3 release rehearsal
# Revisions following the current production head must be additive.
PENDING_REVISIONS = [
    "e8a7c5d2b193", "e93b6a4d2c17", "eb23f7c8142a",
    "ec94ba120d35", "ed83fc290b61", "ef4198a62d07", "ac40d59e17b2",
]
# Lowest point the chain can be downgraded to: be9e0d020814's downgrade
# deliberately raises NotImplementedError (enum -> varchar is one-way).
REVERSIBLE_FLOOR = "be9e0d020814"
STAMPED_NOOP_REVISIONS = {"00b6bb99abcb", "45b9db842b5c"}

sys.path.insert(0, str(DEV_ROOT / "dev"))
import schema_snapshot  # noqa: E402

# Documented differences between the migration-built schema (A) and the
# model metadata (B). Each entry must be justified; anything else fails.
#  - server defaults: present in the DB (migrations / direct SQL), the models
#    use Python-side defaults instead. Behaviour-compatible.
#  (user_audit_logs.user_id/actor_id resolved in batch 2: production is
#   VARCHAR, model corrected to match.)
#  - remediation_pattern enum: orphaned by f9d6d9d41911 (dropped the old
#    `vulnerabilities` table, not its type). Confirmed present in production.
KNOWN_MODEL_DIFFERENCES = {
    "COLUMN default differs: attack_chains.chain_data",
    "COLUMN default differs: attack_chains.created_at",
    "COLUMN default differs: attack_chains.id",
    "COLUMN default differs: attack_chains.status",
    "COLUMN default differs: attack_chains.updated_at",
    "COLUMN default differs: script_feedback.created_at",
    "COLUMN default differs: script_feedback.updated_at",
    "COLUMN default differs: tracker_tenants.created_at",
    "COLUMN default differs: tracker_tenants.updated_at",
    "COLUMN default differs: user_audit_logs.created_at",
    "COLUMN default differs: users.failed_login_count",
    "COLUMN default differs: users.must_change_password",
    "COLUMN default differs: users.totp_enabled",
    "COLUMN default differs: users.totp_required",
    "COLUMN default differs: vuln_tracker.count",
    "COLUMN default differs: vuln_tracker.created_at",
    "COLUMN default differs: vuln_tracker.risk_register",
    "COLUMN default differs: vuln_tracker.status",
    "COLUMN default differs: vuln_tracker.updated_at",
    "COLUMN default differs: vulnerability_findings.is_exploitable",
    "ENUM remediation_pattern",
}


def _migtest_url():
    url = make_url(os.environ["TEST_DATABASE_URL"]).set(database="vulnops_migtest")
    rendered = url.render_as_string(hide_password=False)
    assert database_url_problems(rendered) == []
    return rendered


def _reset(url):
    eng = create_engine(url)
    with eng.begin() as c:
        c.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
    eng.dispose()


def _alembic(url, *args):
    env = dict(os.environ, DATABASE_URL=url)
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=str(BACKEND), env=env,
                          capture_output=True, text=True, timeout=300)


def _ok(r):
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
    return r


def _revisions():
    out = {}
    for f in sorted(VERSIONS.glob("*.py")):
        tree = ast.parse(f.read_text())
        vals = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in ("revision", "down_revision"):
                    vals[node.targets[0].id] = ast.literal_eval(node.value)
        out[f.name] = vals
    return out


# ── static checks ─────────────────────────────────────────────────────────
@pytest.mark.migration
def test_revision_ids_unique_and_linear():
    revs = _revisions()
    ids = [v["revision"] for v in revs.values()]
    assert len(ids) == len(set(ids)), "duplicate revision IDs"
    downs = [v["down_revision"] for v in revs.values()]
    assert downs.count(None) == 1, "more than one base"
    assert len(downs) == len(set(downs)), "branch: two revisions share a parent"
    assert set(d for d in downs if d) <= set(ids), "down_revision points at unknown revision"


@pytest.mark.migration
def test_no_stray_migration_directories():
    assert not (BACKEND / "alembic" / "versions").exists()


@pytest.mark.migration
def test_stamped_drift_revisions_are_noops():
    for f in VERSIONS.glob("*.py"):
        rev = _revisions()[f.name]["revision"]
        if rev in STAMPED_NOOP_REVISIONS:
            src = f.read_text()
            for fn in ("upgrade", "downgrade"):
                body = re.search(rf"def {fn}\(\) -> None:\n((?:    .*\n?)+)", src).group(1)
                assert body.strip() == "pass", f"{rev}.{fn} must stay a no-op"


@pytest.mark.migration
def test_single_head_descends_from_production_head():
    url = _migtest_url()
    r = _ok(_alembic(url, "heads"))
    heads = [l for l in r.stdout.splitlines() if "(head)" in l]
    expected_head = PENDING_REVISIONS[-1] if PENDING_REVISIONS else PRODUCTION_HEAD
    assert len(heads) == 1 and heads[0].startswith(expected_head), r.stdout
    hist = _ok(_alembic(url, "history", "-r", f"{PRODUCTION_HEAD}:head")).stdout
    for rev in PENDING_REVISIONS:
        assert rev in hist


@pytest.mark.migration
def test_alembic_refuses_production_database():
    r = _alembic("postgresql://nobody@/vulnops?host=/run/postgresql", "current")
    assert r.returncode != 0
    assert "Refusing to run migrations against database 'vulnops'" in (r.stderr + r.stdout)


# ── database checks ───────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def fresh_head_snapshot():
    url = _migtest_url()
    _reset(url)
    _ok(_alembic(url, "upgrade", "head"))
    return schema_snapshot.snapshot("vulnops_migtest")


@pytest.fixture(scope="module")
def fresh_prod_head_snapshot():
    """Fresh install stopped at the production revision (for parity)."""
    url = _migtest_url()
    _reset(url)
    _ok(_alembic(url, "upgrade", PRODUCTION_HEAD))
    snap = schema_snapshot.snapshot("vulnops_migtest")
    _reset(url)
    return snap


@pytest.mark.migration
def test_upgrade_head_from_empty_database(fresh_head_snapshot):
    r = _ok(_alembic(_migtest_url(), "current"))
    assert "(head)" in r.stdout
    for t in ("attack_chains", "vuln_tracker", "tracker_tenants", "users", "script_feedback"):
        assert t in fresh_head_snapshot["tables"]


@pytest.mark.migration
def test_downgrade_then_upgrade_reproduces_schema(fresh_head_snapshot):
    url = _migtest_url()
    _ok(_alembic(url, "downgrade", REVERSIBLE_FLOOR))
    _ok(_alembic(url, "upgrade", "head"))
    again = schema_snapshot.snapshot("vulnops_migtest")
    assert schema_snapshot.diff(fresh_head_snapshot, again) == []


@pytest.mark.migration
def test_downgrade_below_floor_is_refused_by_design():
    url = _migtest_url()
    _reset(url)
    _ok(_alembic(url, "upgrade", "head"))
    r = _alembic(url, "downgrade", "base")
    assert r.returncode != 0 and "Downgrade not supported" in (r.stdout + r.stderr)
    _reset(url)


@pytest.mark.migration
def test_fresh_chain_matches_models_except_documented(fresh_head_snapshot):
    """Model metadata vs migration-built schema: only documented differences."""
    from app.models.base import Base

    url = make_url(_migtest_url())
    _reset(url.render_as_string(hide_password=False))
    eng = create_engine(url)
    Base.metadata.create_all(eng)
    eng.dispose()
    models = schema_snapshot.snapshot("vulnops_migtest")
    _reset(url.render_as_string(hide_password=False))

    unexpected = [d for d in schema_snapshot.diff(fresh_head_snapshot, models)
                  if not any(d.startswith(k) for k in KNOWN_MODEL_DIFFERENCES)]
    assert unexpected == []


@pytest.mark.migration
def test_fresh_chain_matches_production_schema_at_production_revision(fresh_prod_head_snapshot):
    """Production schema (read-only pg_dump, dev/load_prod_schema.sh) must equal
    a fresh install stopped at the production revision."""
    snap = DEV_ROOT / "var" / "reports" / "schema" / "prod_schema.json"
    if not snap.exists():
        pytest.skip("evidence pending: production schema dump not loaded")
    prod = json.loads(snap.read_text())
    assert schema_snapshot.diff(prod, fresh_prod_head_snapshot) == []


@pytest.mark.migration
def test_production_upgrade_path_is_additive():
    """What production would run (production head -> head) must be additive:
    no DROP, no column type/nullability changes, no DELETE; only the declared
    pending revisions."""
    r = _ok(_alembic(_migtest_url(), "upgrade", f"{PRODUCTION_HEAD}:head", "--sql"))
    sql = r.stdout
    stmts = [l.strip() for l in sql.splitlines()
             if re.match(r"\s*(CREATE|ALTER|DROP|INSERT|UPDATE|DELETE)\b", l, re.I)]
    # Reviewed exception: widening vm_plugins.cves (catalogue-only in PostgreSQL).
    allowed = {"ALTER TABLE vm_plugins ALTER COLUMN cves TYPE VARCHAR(8000);"}
    forbidden = [l for l in stmts if l not in allowed and (re.match(r"(DROP|DELETE)\b", l, re.I)
                 or re.search(r"ALTER COLUMN .* (TYPE|SET NOT NULL|DROP)", l, re.I))]
    assert forbidden == [], forbidden
    ran = re.findall(r"Running upgrade (\w+) -> (\w+)", r.stderr)
    assert [b for _, b in ran] == PENDING_REVISIONS, ran


@pytest.mark.migration
def test_repaired_revisions_keep_original_ids_and_parents():
    revisions = {v["revision"]: v["down_revision"] for v in _revisions().values()}
    assert "34cd5cc9b3fb" in revisions
    assert "00b6bb99abcb" in revisions
    assert "45b9db842b5c" in revisions
