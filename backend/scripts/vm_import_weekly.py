"""Import weekly Tenable exports from files on the server, through the SAME
services as the authenticated upload page (no shortcut into the tables):

  staging copy -> ingest.preview_weekly_batch (parse, estate detection, counts,
  warnings, blockers) -> services.vm.saving.save_batch (one transaction, upload
  history, tracker device maths, change log) -> stored history figures rebuilt.

Usage (dry run first; nothing is written to the database in a dry run):
  venv/bin/python scripts/vm_import_weekly.py --tenant-id T --user admin@example \
      --week-ending 2026-11-03 FB="/path/fb (7).csv" FR=/path/fr.csv ...
  ... the same with --apply to save. --replace allows replacing an existing
  upload of the same estate and week (the replaced version can be restored
  with Undo in the UI).

Every file must be matched to the estate given for it: by its assets when the
estate already has uploads, otherwise by its file name, or (first upload with
an unhelpful file name) by the explicit CODE= given here. A file whose assets
match a different estate is refused. Prints aggregate counts only, never rows.
"""
import argparse
import hashlib
import os
import shutil
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.models  # noqa: E402,F401
from app.database import SessionLocal  # noqa: E402
from app.models.user import User  # noqa: E402
from app.models.vm import VmUploadBatch  # noqa: E402
from app.services.vm import derived, ingest  # noqa: E402
from app.services.vm.saving import save_batch  # noqa: E402
from app.services.vm.scope import build_ctx  # noqa: E402


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tenant-id", required=True)
    ap.add_argument("--user", required=True, help="e-mail of the active user the import is recorded under")
    ap.add_argument("--week-ending", required=True, type=date.fromisoformat)
    ap.add_argument("--apply", action="store_true", help="save (default: dry run, nothing written)")
    ap.add_argument("--replace", action="store_true", help="allow replacing an upload of the same estate and week")
    ap.add_argument("files", nargs="+", help='CODE=PATH, e.g. FB="/var/lib/vulnops-import/fb (7).csv"')
    a = ap.parse_args(argv)

    pairs = []
    for spec in a.files:
        code, sep, path = spec.partition("=")
        p = Path(path)
        if not sep or not code or not p.is_file():
            print(f"error: {spec!r} is not CODE=existing-file")
            return 2
        pairs.append((code.strip().upper(), p))

    db = SessionLocal()
    batch_dir = None
    try:
        from app.config import get_settings
        cfg = get_settings()
        user = db.query(User).filter(User.email == a.user).first()
        # same organisation rule as the API (dependencies.get_effective_tenant_id):
        # a user without an organisation acts in the on-prem organisation in single-tenant mode
        effective = (user.tenant_id or (cfg.ONPREM_TENANT_ID if cfg.is_single_tenant else None)) if user else None
        if user is None or not user.is_active or effective != a.tenant_id:
            print("error: no active user with that e-mail in this organisation")
            return 2
        ctx = build_ctx(db, user, a.tenant_id)            # same scope rules as the API
        by_code = {e.code: e for e in ctx.estates}
        for code, _ in pairs:
            if code not in by_code:
                print(f"error: estate {code} is not one of {sorted(by_code)} for this user")
                return 2
            if by_code[code].id not in ctx.writable:
                print(f"error: {a.user} has read-only access to {code}")
                return 2

        b = VmUploadBatch(tenant_id=a.tenant_id, kind="weekly", week_ending=a.week_ending, status="receiving",
                          created_by=user.id, items=[])
        db.add(b)
        db.flush()
        batch_dir = ingest.staging_dir(b.id)
        batch_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        items, digests = [], {}
        for i, (code, p) in enumerate(pairs):
            dest = batch_dir / f"{i}.csv"
            shutil.copyfile(p, dest)
            os.chmod(dest, 0o600)
            digests[i] = sha256(p)
            if sha256(dest) != digests[i]:
                print(f"error: staging copy of {p.name} does not match the original")
                return 1
            items.append({"file_name": p.name[:255], "path": str(dest), "size": p.stat().st_size, "status": "waiting"})
        b.items = items
        b.status = "parsing"
        ingest.preview_weekly_batch(db, b, ctx.estates)    # parse + detection + counts + checks

        by_id = {e.id: e for e in ctx.estates}
        problems, out = [], []
        for i, ((code, p), it) in enumerate(zip(pairs, b.items)):
            it = dict(it)
            want = by_code[code]
            det = it.get("detection") or {}
            if it.get("status") == "error":
                problems.append(f"{p.name}: {it.get('error')}")
            elif det.get("content_estate_code") and det["content_estate_code"] != code:
                problems.append(f"{p.name}: its assets match {det['content_estate_code']}, not {code}")
            else:
                if det.get("estate_code") not in (None, code):
                    problems.append(f"{p.name}: file name suggests {det['estate_code']}, not {code}")
                it["chosen_estate_id"] = want.id
                it = ingest.evaluate_item(db, it, a.week_ending, by_id)
                existing = ingest._latest_week(db, want.id) == a.week_ending
                if existing and not a.replace:
                    problems.append(f"{p.name}: {code} already has an upload for {a.week_ending} "
                                    "(use --replace to replace it; Undo restores it)")
                for x in it.get("blockers") or []:
                    problems.append(f"{p.name}: blocker: {x}")
            b.items = b.items[:i] + [it] + b.items[i + 1:]
            c = it.get("counts") or {}
            out.append((code, p.name, digests[i][:16], det.get("method"), det.get("overlap"), c.get("open"),
                        c.get("new"), c.get("fixed_kept"), c.get("assets"), it.get("warnings") or [],
                        it.get("blockers") or []))

        print(f"Week ending {a.week_ending}; recorded under {user.email}; {'APPLY' if a.apply else 'DRY RUN'}")
        print(f"{'Estate':6} {'File':22} {'SHA-256 (16)':17} {'Matched by':17} {'Open':>7} {'New':>7} "
              f"{'Fixed kept':>10} {'Assets':>7}")
        for code, name, dig, method, overlap, o, n, f, s, warn, block in out:
            print(f"{code:6} {name[:22]:22} {dig:17} {str(method) + (f' {overlap:.0%}' if overlap else ''):17} "
                  f"{str(o):>7} {str(n):>7} {str(f):>10} {str(s):>7}")
            for w in warn:
                print(f"         warning: {w}")
        if problems:
            print("\nNot imported:")
            for x in problems:
                print(f"  - {x}")
            db.rollback()
            return 1
        if not a.apply:
            db.rollback()
            print("\nDry run: nothing was saved. Re-run with --apply to save.")
            return 0

        b.status, b.committed_by, b.result = "saving", user.id, {}
        ctx.log("upload_batch", b.id, f"Imported {len(pairs)} weekly file(s) for {a.week_ending} from the server",
                files=[{"estate": c, "file": p.name, "sha256": digests[i]} for i, (c, p) in enumerate(pairs)])
        saved = save_batch(ctx, b)                          # one transaction, as the UI's background save
        b.status, b.result = "saved", {"saved": saved}
        db.commit()
        for s in saved:
            print(f"saved {s['estate_code']}: upload {s['upload_id']} counts {s['counts']}"
                  + (" (replaced the previous version; Undo restores it)" if s["replaced"] else ""))
        for code, _ in pairs:
            derived.refresh(db, a.tenant_id, by_code[code], ctx.settings)
        print("Stored history figures rebuilt. Undo is available on the upload page.")
        return 0
    finally:
        db.rollback()
        db.close()
        if batch_dir is not None:
            shutil.rmtree(batch_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
