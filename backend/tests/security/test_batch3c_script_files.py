"""P0 batch 3c: script path traversal (S06) and cross-tenant artifacts (S05)."""
import re
from pathlib import Path

import pytest

from app.models.script import ScriptType
from app.models.user import UserRole
from app.services import script_file_manager as sfm
from tests.factories import (auth_headers, make_finding, make_tenant, make_upload, make_user,
                             token_for)


@pytest.fixture(autouse=True)
def _isolated_scripts_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(sfm, "SCRIPTS_DIR", tmp_path / "scripts")
    (tmp_path / "scripts").mkdir()


@pytest.mark.parametrize("bad", ["", "../etc", "1/2", "..", "12345678901", "１２３", "12 ", "0x1F",
                                 "1\x00", "/etc/passwd"])
def test_invalid_plugin_ids_rejected(bad):
    with pytest.raises(sfm.UnsafeScriptPath):
        sfm.validate_plugin_id(bad)


@pytest.mark.parametrize("bad_tenant", ["", "..", "../x", "a/b", "x" * 65])
def test_invalid_tenant_ids_rejected(bad_tenant):
    with pytest.raises(sfm.UnsafeScriptPath):
        sfm.save_script_to_disk(bad_tenant, "100", ScriptType.DETECTION, "x")


def test_files_are_tenant_scoped_and_do_not_collide():
    a = sfm.save_script_to_disk("tenant-a", "100", ScriptType.DETECTION, "A")
    b = sfm.save_script_to_disk("tenant-b", "100", ScriptType.DETECTION, "B")
    assert a != b
    assert a.read_text() == "A" and b.read_text() == "B"
    base = sfm.SCRIPTS_DIR.resolve()
    assert a.parent == base / "tenant-a" / "100" and b.parent == base / "tenant-b" / "100"
    sfm.save_script_to_disk("tenant-a", "100", ScriptType.DETECTION, "A2")
    assert len(sfm.list_archives("tenant-a", "100", ScriptType.DETECTION)) == 1
    assert sfm.list_archives("tenant-b", "100", ScriptType.DETECTION) == []


def test_legacy_shared_file_is_read_only_fallback():
    legacy = sfm.SCRIPTS_DIR / "777" / "777_detection.txt"
    legacy.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_text("legacy")
    assert sfm.get_script_path("tenant-c", "777", ScriptType.DETECTION).resolve() == legacy.resolve()
    sfm.save_script_to_disk("tenant-c", "777", ScriptType.DETECTION, "new")
    assert legacy.read_text() == "legacy"                     # never modified
    assert sfm.get_script_path("tenant-c", "777", ScriptType.DETECTION).read_text() == "new"


def test_csv_row_with_traversal_plugin_id_rejected():
    from app.services.csv_parser import _row_to_finding

    with pytest.raises(ValueError, match="plugin ID"):
        _row_to_finding({"definition.id": "../../etc/x", "definition.name": "n",
                         "severity": "High", "output": ""}, "upload", "tenant")
    f = _row_to_finding({"definition.id": " 100001 ", "definition.name": "n",
                         "severity": "High", "output": "Path : /opt/example\nInstalled version : 1.2.3"}, "upload", "tenant")
    assert f.plugin_id == "100001"
    assert (f.install_path, f.installed_version) == ("/opt/example", "1.2.3")


def test_generator_always_passes_tenant_to_disk_writes():
    src = Path(sfm.__file__).with_name("script_generator.py").read_text()
    calls = re.findall(r"save_script_to_disk\(([^)]*)\)", src)
    assert calls and all(c.split(",")[0].strip() == "tenant_id" for c in calls), calls


def test_hard_delete_removes_only_own_tenant_files(client, db):
    alpha, beta = make_tenant(db, "alpha"), make_tenant(db, "beta")
    admin = make_user(db, alpha, UserRole.TENANT_ADMIN)
    f = make_finding(db, alpha, make_upload(db, alpha), plugin_id="4242")
    own = sfm.save_script_to_disk(alpha.id, "4242", ScriptType.DETECTION, "a")
    other = sfm.save_script_to_disk(beta.id, "4242", ScriptType.DETECTION, "b")
    r = client.delete(f"/api/vulnerabilities/{f.id}", headers=auth_headers(token_for(client, admin)))
    assert r.status_code in (200, 204), r.text
    assert not own.exists() and other.exists()
