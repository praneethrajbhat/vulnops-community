"""The production-schema evidence pipeline (dev/load_prod_schema.sh) must
round-trip a pg_dump exactly and reject anything that is not pure DDL."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
DEV_ROOT = BACKEND.parent
RUN = DEV_ROOT / "var" / "run"
sys.path.insert(0, str(DEV_ROOT / "dev"))
import schema_snapshot  # noqa: E402

PG_DUMP_FLAGS = ["--schema-only", "--no-owner", "--no-privileges", "--no-comments",
                 "--no-security-labels", "--no-subscriptions", "--no-publications",
                 "--no-tablespaces"]


@pytest.fixture(scope="module")
def chain_dump(tmp_path_factory):
    d = tmp_path_factory.mktemp("evidence")
    env = dict(os.environ)
    env["DATABASE_URL"] = env["TEST_DATABASE_URL"].replace("vulnops_test", "vulnops_migtest")
    subprocess.run(["psql", "-h", str(RUN), "-d", "vulnops_migtest", "-qc",
                    "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"], check=True,
                   capture_output=True)
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=str(BACKEND),
                   env=env, check=True, capture_output=True)
    dump = d / "dump.sql"
    subprocess.run(["pg_dump", "-h", str(RUN), *PG_DUMP_FLAGS, "-d", "vulnops_migtest",
                    "-f", str(dump)], check=True)
    return d, dump, schema_snapshot.snapshot("vulnops_migtest")


def _load(src, out):
    return subprocess.run([str(DEV_ROOT / "dev" / "load_prod_schema.sh"), str(src), str(out)],
                          capture_output=True, text=True)


def test_dump_roundtrip_is_exact(chain_dump):
    d, dump, chain = chain_dump
    r = _load(dump, d / "roundtrip.json")
    assert r.returncode == 0, r.stderr
    import json

    assert schema_snapshot.diff(chain, json.loads((d / "roundtrip.json").read_text())) == []


@pytest.mark.parametrize("bad", [
    "INSERT INTO users VALUES (1);",
    "COPY public.users (id) FROM stdin;",
    "ALTER TABLE users OWNER TO vulnops;",
    "CREATE ROLE x LOGIN PASSWORD 'y';",
    "GRANT ALL ON users TO public;",
    "\\! id",
    "SELECT 'postgresql://u:p@h/db';",
])
def test_non_ddl_content_rejected(chain_dump, bad):
    d, dump, _ = chain_dump
    bad_file = d / "bad.sql"
    bad_file.write_text(dump.read_text() + "\n" + bad + "\n")
    r = _load(bad_file, d / "x.json")
    assert r.returncode == 2, (bad, r.stdout, r.stderr)
    assert "REJECTED" in r.stderr
