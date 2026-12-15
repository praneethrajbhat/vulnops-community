"""scripts/vm_import_weekly.py: same services as the UI, dry run writes nothing,
refuses wrong estates and accidental replacement, apply is audited and undoable."""
import importlib.util
from pathlib import Path

from sqlalchemy import text

from app.models.vm import ChangeLog, VmUpload
from tests.vm.tenable_fixtures import csv_bytes, finding, host

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "vm_import_weekly.py"


def _cli():
    spec = importlib.util.spec_from_file_location("vm_import_weekly", SCRIPT)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.main


def _files(tmp_path):
    bus = tmp_path / "corp (7).csv"
    bus.write_bytes(csv_bytes([finding(f"b{i}", host(f"bus{i % 3}"), str(100001 + i), "High", first="2026-09-01")
                               for i in range(9)]))
    rail = tmp_path / "export-2.csv"
    rail.write_bytes(csv_bytes([finding("r1", host("rail1"), "100001", "Critical", first="2026-10-01")]))
    return bus, rail


def _count(db, org):
    return db.execute(text("SELECT count(*) FROM vm_uploads WHERE tenant_id = :t"), {"t": org["tenant"].id}).scalar()


def test_dry_run_then_apply_then_refuse_replace(db, org, tmp_path, capsys):
    main = _cli()
    bus, rail = _files(tmp_path)
    admin = org["users"]["admin"]
    args = ["--tenant-id", org["tenant"].id, "--user", admin.email, "--week-ending", "2026-11-03",
            f"CORP={bus}", f"RND={rail}"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "nothing was saved" in out and "bus0" not in out.lower()
    db.expire_all()
    assert _count(db, org) == 0 and db.execute(text("SELECT count(*) FROM vm_upload_batches")).scalar() == 0
    assert main(args + ["--apply"]) == 0
    db.expire_all()
    ups = db.query(VmUpload).filter(VmUpload.tenant_id == org["tenant"].id).all()
    assert sorted((u.estate_id, u.week_ending.isoformat()) for u in ups) == sorted(
        [(org["estates"]["CORP"], "2026-11-03"), (org["estates"]["RND"], "2026-11-03")])
    assert db.query(ChangeLog).filter(ChangeLog.tenant_id == org["tenant"].id,
                                      ChangeLog.action.like("Imported 2 weekly file(s)%")).count() == 1
    assert db.query(ChangeLog).filter(ChangeLog.action.like("Saved CORP 2026-11-03%")).count() == 1
    assert db.execute(text("SELECT count(*) FROM vm_trend_points WHERE estate_id = :e AND variant IN ('A', 'S', 'D')"),
                      {"e": org["estates"]["CORP"]}).scalar() == 3
    assert main(args + ["--apply"]) == 1                                  # same week again: refused
    assert "already has an upload" in capsys.readouterr().out
    assert main(args + ["--apply", "--replace"]) == 0
    db.expire_all()
    assert db.query(VmUpload).filter(VmUpload.tenant_id == org["tenant"].id, VmUpload.is_current.is_(True)).count() == 2


def test_refuses_wrong_estate_and_read_only_user(db, org, tmp_path, capsys):
    main = _cli()
    bus, rail = _files(tmp_path)
    admin = org["users"]["admin"]
    base = ["--tenant-id", org["tenant"].id, "--user", admin.email, "--week-ending", "2026-11-03"]
    assert main(base + [f"CORP={bus}", "--apply"]) == 0
    capsys.readouterr()
    # a later file whose assets are Field Operations's, declared as RND
    later = tmp_path / "rnd.csv"
    later.write_bytes(bus.read_bytes())
    base2 = ["--tenant-id", org["tenant"].id, "--user", admin.email, "--week-ending", "2026-11-10"]
    assert main(base2 + [f"RND={later}", "--apply"]) == 1
    assert "assets match CORP, not RND" in capsys.readouterr().out
    assert main(["--tenant-id", org["tenant"].id, "--user", "nobody@x.example", "--week-ending", "2026-11-10",
                 f"CORP={bus}"]) == 2
    from app.models.vm import UserEstateAccess
    eng = org["users"]["eng"]
    db.add(UserEstateAccess(tenant_id=org["tenant"].id, user_id=eng.id, estate_id=org["estates"]["CORP"], access="read"))
    db.commit()
    assert main(["--tenant-id", org["tenant"].id, "--user", eng.email, "--week-ending", "2026-11-10",
                 f"CORP={bus}"]) == 2
    assert "read-only" in capsys.readouterr().out


def test_user_without_organisation_uses_the_single_tenant_rule(db, org, tmp_path, capsys, monkeypatch):
    from app.config import get_settings
    from app.models.user import UserRole
    from tests.factories import make_user
    main = _cli()
    bus, _ = _files(tmp_path)
    sa = make_user(db, None, UserRole.SUPERADMIN)
    args = ["--tenant-id", org["tenant"].id, "--user", sa.email, "--week-ending", "2026-11-03", f"CORP={bus}"]
    monkeypatch.setattr(get_settings(), "TENANT_MODE", "multi")
    assert main(args) == 2                                               # multi-tenant: refused
    monkeypatch.setattr(get_settings(), "TENANT_MODE", "single")
    monkeypatch.setattr(get_settings(), "ONPREM_TENANT_ID", org["tenant"].id)
    assert main(args) == 0 and "DRY RUN" in capsys.readouterr().out
