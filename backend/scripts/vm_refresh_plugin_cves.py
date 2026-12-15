"""Restore plugin CVE lists that an earlier import cut at 400 characters, from the
same Tenable exports (Addendum 1 §3). Snapshots and findings are not touched.

Only extends a stored list that is an exact prefix of the list in the file (the
old 400-character cut); never adds CVEs to a plugin that had none and never
changes a list that differs. Lists are kept up to 8,000 characters (cut at a
CVE boundary). Dry run by default; --apply writes and logs one change-log row.

  venv/bin/python scripts/vm_refresh_plugin_cves.py --tenant-id T --user EMAIL FILE [FILE...] [--apply]
"""
import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.models  # noqa: E402,F401
from app.database import SessionLocal  # noqa: E402
from app.models.user import User  # noqa: E402
from app.models.vm import ChangeLog, VmPlugin  # noqa: E402
from app.services.vm import derived, ingest, tenable_csv as tc  # noqa: E402
from app.services.vm.scope import build_ctx  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant-id", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("files", nargs="+")
    a = ap.parse_args(argv)
    full = {}
    stats = Counter()
    for f in a.files:
        for row in tc.iter_rows(f):
            pid = tc.plugin_id(row)
            if pid and pid.isdigit() and pid not in full:
                full[pid] = ingest._cves(row.get("definition.cve"), stats)
    db = SessionLocal()
    try:
        from app.config import get_settings
        cfg = get_settings()
        user = db.query(User).filter(User.email == a.user).first()
        eff = (user.tenant_id or (cfg.ONPREM_TENANT_ID if cfg.is_single_tenant else None)) if user else None
        if user is None or eff != a.tenant_id:
            print("error: unknown user for this organisation")
            return 2
        ctx = build_ctx(db, user, a.tenant_id)
        c = Counter()
        for p in db.query(VmPlugin).filter(VmPlugin.tenant_id == a.tenant_id, VmPlugin.plugin_id.in_(list(full))):
            new, old = full[p.plugin_id], p.cves or ""
            if not old or new == old:
                c["unchanged" if new == old else "no_stored_cves_left_alone"] += 1
            elif len(new) > len(old) and new.startswith(old.rstrip(", ").rsplit(",", 1)[0]):
                c["extended"] += 1
                if a.apply:
                    p.cves = new
            else:
                c["different_left_alone"] += 1
        print(f"plugins in files: {len(full)}; {dict(c)}; lists over 8,000 characters kept to 8,000: "
              f"{stats['cve_truncated']}")
        if not a.apply:
            db.rollback()
            print("dry run: nothing written")
            return 0
        db.add(ChangeLog(tenant_id=a.tenant_id, entity_type="vm_plugins", entity_id=a.tenant_id, actor_id=user.id,
                         action=f"Restored {c['extended']} CVE list(s) cut at 400 characters (from the source exports)",
                         detail={"files": [Path(f).name for f in a.files]}))
        db.commit()
        for e in ctx.estates:
            derived.refresh(db, a.tenant_id, e, ctx.settings)
        print("applied; stored figures refreshed")
        return 0
    finally:
        db.rollback()
        db.close()


if __name__ == "__main__":
    sys.exit(main())
