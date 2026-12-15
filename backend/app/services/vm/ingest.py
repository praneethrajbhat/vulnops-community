"""
Weekly Tenable ingestion (spec section 4) and scan-health ingestion (3.2, 6.9).

Flow: files are saved to the staging dir -> parsed (Celery) into a compact
gzip JSON per file -> preview (detection, counts, warnings, blockers) -> the
user saves -> each file commits in ONE database transaction (replacing the
spec's ordered parts writes) -> staging is deleted.
"""
import gzip
import json
import os
import re
import shutil
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.vm import (ClientEstate, ScanHealthDevice, VmAsset, VmFinding, VmPlugin, VmUpload,
                           VmUploadBatch)
from app.services.vm import detection, scan_health, scoring, tenable_csv as tc

STAGING_VERSION = 1


# ── staging ───────────────────────────────────────────────────────────────
def staging_dir(batch_id: str) -> Path:
    base = Path(get_settings().VM_STAGING_DIR)
    d = (base / batch_id).resolve()
    if base.resolve() not in d.parents:
        raise ValueError("invalid batch id")
    return d


def _dump(path: Path, obj):
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        json.dump(obj, fh, separators=(",", ":"), default=str)


def _load(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return json.load(fh)


def discard_batch_files(batch_id: str):
    shutil.rmtree(staging_dir(batch_id), ignore_errors=True)


def _iso(d: Optional[date]) -> Optional[str]:
    return d.isoformat() if d else None


def _d(s: Optional[str]) -> Optional[date]:
    return date.fromisoformat(s) if s else None


# ── weekly parse ──────────────────────────────────────────────────────────
CVE_STORE_CAP = 8000          # stored per plugin (Addendum 1); read cap is 20,000 (tenable_csv)


def _cves(raw: Optional[str], stats: Counter) -> str:
    """Normalise a CVE list (comma/space separated) and keep up to CVE_STORE_CAP
    characters, cutting at a separator; cuts are counted for an upload warning."""
    v = ", ".join(x for x in re.split(r"[\s,;]+", (raw or "").strip()) if x)
    if len(v) > CVE_STORE_CAP:
        stats["cve_truncated"] += 1
        v = v[:CVE_STORE_CAP].rsplit(", ", 1)[0]
    return v


def parse_weekly(path: str) -> dict:
    """Parse one weekly export into the staging structure (all rows kept;
    the Fixed-row window depends on the estate and is applied at save)."""
    hdr = tc.header(path)
    plugins, assets, findings = {}, {}, []
    stats = Counter()
    by_sev = Counter()
    all_cred = True
    max_rows = get_settings().VM_MAX_ROWS
    for idx, row in enumerate(tc.iter_rows(path), start=1):
        if idx > max_rows:
            raise ValueError(f"The export has more than {max_rows:,} rows; split it and upload the parts")
        pid = tc.plugin_id(row)
        if not pid or not pid.isdigit() or len(pid) > 10:
            stats["bad_rows"] += 1
            continue
        if pid not in tc.CREDENTIAL_PLUGINS:
            all_cred = False
        stats["rows"] += 1
        sev = scoring.normalize_severity(tc.severity_raw(row))
        if pid not in plugins:
            cv, src = tc.cvss(row)
            plugins[pid] = {
                "name": tc.first(row, "definition.name")[:512], "family": tc.first(row, "definition.family")[:256],
                "severity": sev, "cvss": cv, "cvss_source": src,
                "vpr": tc.parse_float(row.get("definition.vpr.score")),
                "epss": tc.parse_float(row.get("definition.epss.score")),
                "kev": tc.parse_bool(row.get("definition.vpr.drivers_on_cisa_kev")
                                     or row.get("definition.vpr_v2.drivers_on_cisa_kev")),
                "exploit": tc.exploit(row),
                "patch_published": _iso(tc.parse_day(row.get("definition.patch_published"))),
                "unsupported": tc.parse_bool(row.get("definition.unsupported_by_vendor")),
                "cves": _cves(row.get("definition.cve"), stats),
            }
        aid = tc.first(row, "asset.id") or tc.machine_name(row, idx)
        if aid not in assets:
            name = tc.machine_name(row, idx)
            assets[aid] = {
                "name": name[:255], "aliases": tc.aliases(row, name), "host_type": tc.host_type(row),
                "os": tc.first(row, "asset.operating_system")[:255] or None,
                "ipv4": tc.first(row, "asset.display_ipv4_address")[:64] or None,
                "fqdn": tc.first(row, "asset.display_fqdn")[:255] or None,
                "asset_owner": (tc.tag_value(row, "assetowner") or "")[:64] or None,
                "owner_tags": tc.tag_values(row, "assetowner")[:10],
                "last_auth": _iso(tc.parse_day(row.get("asset.last_authenticated_scan_time"))),
                "last_licensed": _iso(tc.parse_day(row.get("asset.last_licensed_scan_time"))),
            }
        ht = assets[aid]["host_type"]
        st = tc.state(row)
        if ht == "O":
            stats["other_rows"] += 1
        else:
            by_sev[sev] += 1
        if st == "F":
            stats["fixed_rows"] += 1
        elif st in ("A", "N"):
            stats["open_active_new"] += 1
        age = tc.parse_float(row.get("age_in_days"))
        detail = {key: value for key, value in (
            ("description", tc.first(row, "definition.description").replace("\x00", "")),
            ("solution", tc.first(row, "definition.solution").replace("\x00", "")),
            ("output", tc.first(row, "output").replace("\x00", "") if pid not in tc.CREDENTIAL_PLUGINS else ""),
        ) if value}
        findings.append([
            tc.finding_id(row, idx)[:80], pid, aid, st,
            _iso(tc.parse_day(tc.first(row, "first_observed", "first_found"))),
            _iso(tc.parse_day(row.get("resurfaced_date"))),
            _iso(tc.parse_day(row.get("last_fixed"))),
            _iso(tc.parse_day(tc.first(row, "last_seen", "last_found"))),
            int(age) if age is not None else None,
            "/".join(x for x in (tc.first(row, "port"), tc.first(row, "protocol")) if x)[:32] or None,
            tc.risk_modified(row),
            sev,      # Capture the snapshot rating even when it matches today's plugin definition.
            detail or None,
        ])
    stats["has_state_column"] = int("state" in hdr)
    stats["has_cve_column"] = int("definition.cve" in hdr)
    return {"v": STAGING_VERSION, "plugins": plugins, "assets": assets, "findings": findings,
            "stats": {**stats, "by_severity": dict(by_sev),
                      "is_scan_health": bool(stats["rows"]) and all_cred,
                      "assets": len(assets)}}


def estate_refs(estates: list) -> list:
    return [detection.EstateRef(id=e.id, code=e.code, sort_order=e.sort_order,
                                filename_hints=list(e.filename_hints or []),
                                fingerprint=set((e.fingerprint or "").split(",")) - {""})
            for e in estates]


def _latest_week(db: Session, estate_id: str, kind: str = "weekly", before: Optional[date] = None):
    q = db.query(func.max(VmUpload.week_ending)).filter(
        VmUpload.estate_id == estate_id, VmUpload.kind == kind, VmUpload.is_current.is_(True))
    if before:
        q = q.filter(VmUpload.week_ending < before)
    return q.scalar()


def _kept_counts(staged: dict, keep_from: date) -> dict:
    assets = staged["assets"]
    c = Counter()
    for f in staged["findings"]:
        if assets[f[2]]["host_type"] == "O":
            continue
        if f[3] == "F":
            if f[6] and _d(f[6]) >= keep_from:
                c["fixed_kept"] += 1
        else:
            c["open"] += 1
            if f[3] == "N":
                c["new"] += 1
    c["assets"] = sum(1 for a in assets.values() if a["host_type"] != "O")
    return dict(c)


def evaluate_item(db: Session, item: dict, week_ending: date, estates_by_id: dict, staged: dict = None) -> dict:
    """(Re)compute counts, warnings and blockers for one weekly item."""
    if item.get("status") in ("error", "split", "merged", "saved"):
        return item
    staged = staged or _load(Path(item["staging"]))
    chosen = item.get("chosen_estate_id")
    prev = _latest_week(db, chosen, before=week_ending) if chosen in estates_by_id else None
    item["counts"] = _kept_counts(staged, detection.keep_from(week_ending, prev))
    existing = chosen in estates_by_id and db.query(VmUpload.id).filter(
        VmUpload.estate_id == chosen, VmUpload.kind == "weekly", VmUpload.week_ending == week_ending,
        VmUpload.is_current.is_(True)).first() is not None
    latest = _latest_week(db, chosen) if chosen in estates_by_id else None
    w, b = detection.checks(
        staged["stats"], detection=item["detection"],
        chosen_estate_id=chosen if chosen in estates_by_id else None,
        confirm_override=bool(item.get("confirm_override")), confirm_no_open=bool(item.get("confirm_no_open")),
        existing_same_week=existing, latest_week=latest, week_ending=week_ending)
    if existing and item.get("provider_source"):
        b.append("A provider preview cannot replace an existing weekly snapshot")
    w = w + owner_tag_warnings(staged, chosen, estates_by_id)
    item["warnings"], item["blockers"] = w, b
    item["status"] = "blocked" if b else "ready"
    return item


def owner_tag_warnings(staged: dict, chosen: Optional[str], estates_by_id: dict) -> list:
    """Assets whose AssetOwner tag names ANOTHER estate's code are kept in the
    chosen estate exactly as exported (never moved); the conflict is recorded."""
    if chosen not in estates_by_id:
        return []
    mine = estates_by_id[chosen].code.upper()
    others = {e.code.upper() for e in estates_by_id.values()} - {mine}
    tags = Counter((a.get("asset_owner") or "").strip().upper() for a in staged.get("assets", {}).values()
                   if a.get("host_type") in ("S", "D"))
    return [f"{n} asset(s) are tagged AssetOwner {code} (another estate); they are kept in {mine} as exported."
            for code, n in sorted(tags.items()) if code in others]


def preview_weekly_batch(db: Session, batch: VmUploadBatch, estates: list):
    refs = estate_refs(estates)
    by_id = {e.id: e for e in estates}
    by_code = {e.code.upper(): e for e in estates}
    tags = owner_tag_map(estates)
    items = []
    for n, item in enumerate(batch.items):
        item = dict(item)
        item["key"] = str(n)
        try:
            staged = parse_weekly(item["path"])
            if staged["stats"].get("is_scan_health"):
                raise ValueError("This is a Scan health export (only credential-check plugins). "
                                 "Load it in Scan health instead.")
            if not staged["stats"].get("rows"):
                raise ValueError("No usable rows found (is this a Tenable findings export?)")
            asset_codes, rows_by, unmatched = owner_split(staged, tags)
            if len(rows_by) >= 2:
                items.extend(_split_item(db, batch, item, n, staged, asset_codes, rows_by, unmatched, by_code, by_id, tags))
                continue
            staging = Path(item["path"]).with_suffix(".json.gz")
            _dump(staging, staged)
            os.unlink(item["path"])
            item.update(staging=str(staging), path=None, role=_role(staged["stats"]),
                        detection=detection.detect(item["file_name"], list(staged["assets"].keys()), refs))
            item["chosen_estate_id"] = item["detection"]["estate_id"]
            item = evaluate_item(db, item, batch.week_ending, by_id, staged)
        except Exception as e:  # noqa: BLE001 - per-file failure shown to the user
            item.update(status="error", error=str(e)[:300] if isinstance(e, ValueError) else
                        "The file could not be read as a Tenable CSV export.")
            if item.get("path") and os.path.exists(item["path"]):
                os.unlink(item["path"])
        items.append(item)
    batch.items = pair_and_evaluate(db, items, batch.week_ending, by_id)
    batch.status = "preview"


def owner_tag_map(estates):
    tags = {}
    for estate in estates:
        for tag in estate.asset_owner_tags or []:
            normalized = str(tag).strip().casefold()
            if normalized:
                tags.setdefault(normalized, set()).add(estate.code.upper())
    return tags


def _split_item(db, batch, item, n, staged, asset_codes, rows_by, unmatched, by_code, by_id, owner_tags) -> list:
    """Parent item (status split) + one child per estate, each with its own payload."""
    base = Path(item["path"])
    order = sorted(rows_by, key=lambda c: -rows_by[c])
    children = []
    for code in order:
        e = by_code[code]
        sub = sub_staged(staged, asset_codes, code)
        sp = base.with_suffix(f".{code.lower()}.json.gz")
        _dump(sp, sub)
        tags = sorted({t for aid, cs in asset_codes.items() if code in cs
                       for t in staged["assets"][aid].get("owner_tags", []) if code in owner_tags.get(t.strip().casefold(), ())})
        child = {"key": f"{n}.{code}", "parent": str(n), "file_name": item["file_name"], "by_tag": True,
                 "size": 0, "staging": str(sp), "path": None, "owner_label": ", ".join(tags),
                 "role": _role(sub["stats"]), "chosen_estate_id": e.id,
                 "detection": {"estate_id": e.id, "estate_code": code, "method": "tags",
                               "content_estate_code": code, "how": "From the AssetOwner tags: " + ", ".join(tags)}}
        children.append(evaluate_item(db, child, batch.week_ending, by_id, sub))
    os.unlink(item["path"])
    item.update(path=None, status="split", warnings=[], blockers=[], unmatched_rows=unmatched,
                message="Split by AssetOwner tag into " + ", ".join(f"{c} ({rows_by[c]:,} rows)" for c in order)
                + (f"; {unmatched:,} rows with no known AssetOwner left out" if unmatched else ""))
    return [item] + children


def _role(stats: dict) -> str:
    """open = open rows only; fixed = Fixed rows only; mixed = both (old single export)."""
    opn = stats.get("open_active_new", 0) + stats.get("resurfaced_rows", 0)
    fx = stats.get("fixed_rows", 0)
    if opn and not fx:
        return "open"
    if fx and not opn:
        return "fixed"
    return "mixed"


def _own_sev(f: list, plugins: dict) -> str:
    return (f[11] if len(f) > 11 and f[11] else None) or (plugins.get(f[1]) or {}).get("severity") or "Info"


def _restat(staged: dict, base: dict) -> dict:
    assets, plugins = staged["assets"], staged["plugins"]
    st, by_sev = Counter(), Counter()
    for f in staged["findings"]:
        st["rows"] += 1
        if assets[f[2]]["host_type"] == "O":
            st["other_rows"] += 1
        else:
            by_sev[_own_sev(f, plugins)] += 1
        if f[3] == "F":
            st["fixed_rows"] += 1
        elif f[3] in ("A", "N"):
            st["open_active_new"] += 1
        elif f[3] == "R":
            st["resurfaced_rows"] += 1
    keep = {k: base.get(k) for k in ("has_state_column", "has_cve_column", "cve_truncated", "bad_rows") if k in base}
    return {**keep, **st, "by_severity": dict(by_sev), "is_scan_health": False, "assets": len(assets)}


def owner_split(staged: dict, tags: dict[str, set[str]]) -> tuple:
    """Estate codes per asset from its AssetOwner tags (a dual-tagged asset maps to both)."""
    asset_codes = {aid: {code for tag in a.get("owner_tags", []) for code in tags.get(tag.strip().casefold(), ())}
                   for aid, a in staged["assets"].items()}
    rows_by, unmatched = Counter(), 0
    for f in staged["findings"]:
        cs = asset_codes.get(f[2]) or set()
        if not cs:
            unmatched += 1
        for c in cs:
            rows_by[c] += 1
    return asset_codes, rows_by, unmatched


def sub_staged(staged: dict, asset_codes: dict, code: str) -> dict:
    assets = {aid: a for aid, a in staged["assets"].items() if code in asset_codes.get(aid, ())}
    findings = [f for f in staged["findings"] if f[2] in assets]
    pids = {f[1] for f in findings}
    out = {"v": STAGING_VERSION, "plugins": {p: v for p, v in staged["plugins"].items() if p in pids},
           "assets": assets, "findings": findings}
    out["stats"] = _restat(out, staged["stats"])
    return out


def merge_staged(op: dict, fx: dict) -> dict:
    """Open payload + fixed payload: plugins by ID, assets by key, findings by ID (the open row wins)."""
    plugins = {**fx["plugins"], **op["plugins"]}
    seen = {f[0] for f in op["findings"]}
    extra = []
    for f in fx["findings"]:
        if f[0] in seen:
            continue
        f = list(f) + [""] * (12 - len(f))
        own = _own_sev(f, fx["plugins"])
        f[11] = own if own != (plugins.get(f[1]) or {}).get("severity") else ""
        extra.append(f)
    out = {"v": STAGING_VERSION, "plugins": plugins, "assets": {**fx["assets"], **op["assets"]},
           "findings": op["findings"] + extra}
    out["stats"] = _restat(out, {**fx["stats"], **op["stats"]})
    return out


FIXED_ONLY_BLOCKER = ("Fixed rows only: add this estate's open-findings export (same week) to the same batch; "
                      "fixed rows are saved together with it.")


def staged_for(items_by_key: dict, it: dict) -> dict:
    """The payload an item saves: merged with its fixed partner when paired."""
    staged = _load(Path(it["staging"]))
    if it.get("paired_with"):
        staged = merge_staged(staged, _load(Path(items_by_key[it["paired_with"]]["staging"])))
    return staged


def pair_and_evaluate(db: Session, items: list, week_ending: date, estates_by_id: dict) -> list:
    """Addendum 2 §2: pair each fixed-only item with an open-only item of the same estate
    (same batch = same week), re-evaluate, and block unpaired fixed-only items."""
    for it in items:
        it.pop("paired_with", None)
        it.pop("paired_into", None)
        if it.get("status") == "merged":
            it["status"] = "ready"
    live = [it for it in items if it.get("status") not in ("error", "split", "saved") and not it.get("skip")
            and it.get("staging")]
    live_keys = {it.get("key") for it in live}
    for fx in [it for it in live if it.get("role") == "fixed"]:
        op = next((o for o in live if o.get("role") == "open" and not o.get("paired_with")
                   and o.get("chosen_estate_id") and o.get("chosen_estate_id") == fx.get("chosen_estate_id")), None)
        if op is not None:
            op["paired_with"], fx["paired_into"] = fx["key"], op["key"]
    by_key = {it["key"]: it for it in items if it.get("key")}
    out = []
    for it in items:
        if it.get("key") not in live_keys or it not in live:
            out.append(it)
            continue
        if it.get("paired_into"):
            partner = by_key[it["paired_into"]]
            code = (partner.get("detection") or {}).get("estate_code") or ""
            it.update(status="merged", warnings=[], blockers=[],
                      message=f"Fixed rows added to {partner['file_name']}" + (f" ({code})" if code else "")
                      + ": saved together as one upload")
            out.append(it)
            continue
        if it.get("role") == "fixed":
            it["confirm_no_open"] = True                     # the Last-Fixed check does not apply
            it = evaluate_item(db, it, week_ending, estates_by_id)
            it["blockers"] = [FIXED_ONLY_BLOCKER] + [b for b in it["blockers"] if "No Active or New" not in b]
            it["status"] = "blocked"
            out.append(it)
            continue
        staged = staged_for(by_key, it) if it.get("paired_with") else None
        it = evaluate_item(db, it, week_ending, estates_by_id, staged)
        if it.get("paired_with"):
            fx = by_key[it["paired_with"]]
            it["warnings"] = it["warnings"] + [f"Includes the Fixed rows from {fx['file_name']} "
                                               f"({it['counts'].get('fixed_kept', 0):,} kept)"]
        out.append(it)
    return out


# ── weekly commit / undo / delete ─────────────────────────────────────────
def commit_weekly_item(db: Session, batch: VmUploadBatch, item: dict, estate: ClientEstate, user_id: str,
                       kev_oob: bool, staged: dict = None) -> VmUpload:
    staged = staged or _load(Path(item["staging"]))
    week = batch.week_ending
    prev = _latest_week(db, estate.id, before=week)
    keep = detection.keep_from(week, prev)
    replaced = db.query(VmUpload).filter(VmUpload.estate_id == estate.id, VmUpload.kind == "weekly",
                                         VmUpload.week_ending == week, VmUpload.is_current.is_(True)).first()
    source = item.get("provider_source")
    if source:
        from app.models.vm import VmConnection

        conn = (db.query(VmConnection).filter_by(id=source["connection_id"], tenant_id=estate.tenant_id,
                                                estate_id=estate.id).with_for_update().first())
        if not conn or not conn.enabled or conn.generation != source["generation"]:
            raise ValueError("The provider connection changed; run a new synchronization preview")
        if replaced:
            raise ValueError("An upload already exists for this estate and date; provider previews cannot replace it")
    if replaced:
        replaced.is_current = False
        db.flush()
    up = VmUpload(tenant_id=estate.tenant_id, estate_id=estate.id, kind="weekly", week_ending=week,
                  file_name=item["file_name"][:500], is_current=True,
                  replaces_upload_id=replaced.id if replaced else None, uploaded_by=user_id,
                  batch_id=batch.id, detection=(item.get("detection") or {}) | ({"provider_source": source} if source else {}),
                  warnings=item.get("warnings") or [],
                  counts=item.get("counts") or {})
    db.add(up)
    db.flush()

    # plugins: latest definition wins
    if staged["plugins"]:
        rows = [{"tenant_id": estate.tenant_id, "plugin_id": pid, **{k: v for k, v in p.items()
                 if k != "patch_published"}, "patch_published": _d(p["patch_published"])}
                for pid, p in staged["plugins"].items()]
        for chunk in _chunks(rows, 1000):
            stmt = pg_insert(VmPlugin.__table__).values(
                [{**r, "id": _uuid(), "created_at": _now(), "updated_at": _now()} for r in chunk])
            stmt = stmt.on_conflict_do_update(
                constraint="uq_vm_plugins_tenant_plugin",
                set_={c: stmt.excluded[c] for c in ("name", "family", "severity", "cvss", "cvss_source", "vpr",
                                                    "epss", "kev", "exploit", "patch_published", "unsupported",
                                                    "cves", "updated_at")})
            db.execute(stmt)

    # assets: newest week wins for descriptive fields
    newest = (estate.fingerprint_week is None) or week >= estate.fingerprint_week
    arows = []
    for aid, a in staged["assets"].items():
        arows.append({"id": _uuid(), "tenant_id": estate.tenant_id, "estate_id": estate.id,
                      "tenable_asset_id": aid[:64], "name": a["name"], "short_key": tc.device_key(a["name"]),
                      "aliases": a["aliases"] or None, "host_type": a["host_type"], "os": a["os"],
                      "ipv4": a["ipv4"], "fqdn": a["fqdn"], "asset_owner": a["asset_owner"],
                      "last_auth_scan": _d(a["last_auth"]), "last_licensed_scan": _d(a["last_licensed"]),
                      "last_upload_id": up.id, "created_at": _now(), "updated_at": _now()})
    for chunk in _chunks(arows, 1000):
        stmt = pg_insert(VmAsset.__table__).values(chunk)
        upd = ["updated_at"] + (["name", "short_key", "aliases", "host_type", "os", "ipv4", "fqdn",
                                 "asset_owner", "last_auth_scan", "last_licensed_scan", "last_upload_id"]
                                if newest else [])
        stmt = stmt.on_conflict_do_update(constraint="uq_vm_assets_estate_asset",
                                          set_={c: stmt.excluded[c] for c in upd})
        db.execute(stmt)
    ids = dict(db.execute(select(VmAsset.tenable_asset_id, VmAsset.id).where(VmAsset.estate_id == estate.id)).all())

    frows = []
    for f in staged["findings"]:
        fid, pid, aid, st, first, resurf, fixed, last, age, port, rm = f[:11]
        own_sev = _own_sev(f, staged["plugins"])
        if st == "F" and not (fixed and _d(fixed) >= keep):
            continue
        start = scoring.first_active_date(_d(first), _d(resurf), week, age)
        frows.append({"id": _uuid(), "tenant_id": estate.tenant_id, "estate_id": estate.id, "upload_id": up.id,
                      "asset_id": ids[aid[:64]], "finding_key": fid, "plugin_id": pid, "state": st,
                      "first_seen": _d(first), "resurfaced": _d(resurf), "last_fixed": _d(fixed),
                      "last_seen": _d(last), "age_days": age, "port": port, "risk_modified": rm,
                      "sla_start": start, "severity": own_sev or None,
                      "scanner_detail": json.dumps(f[12]) if len(f) > 12 and f[12] else None,
                      "created_at": _now(), "updated_at": _now()})
    _bulk_insert_findings(db, frows)
    # Fresh statistics: right after a large insert the planner otherwise has
    # none and the first snapshot queries can be 10x slower.
    db.execute(text("ANALYZE vm_findings"))
    db.execute(text("ANALYZE vm_assets"))

    if newest:
        estate.fingerprint = detection.fingerprint(staged["assets"].keys())
        estate.fingerprint_week = week
    if os.path.exists(item["staging"]):
        os.unlink(item["staging"])
    return up


def undo_upload(db: Session, up: VmUpload):
    """Restore the version this upload replaced, or remove it if it was new."""
    if up.replaces_upload_id:
        prev = db.get(VmUpload, up.replaces_upload_id)
        db.delete(up)
        db.flush()
        if prev is not None:
            prev.is_current = True
    else:
        db.delete(up)


def retention_candidates(uploads: list) -> list:
    """Spec 4.8: every upload except the latest one in each Monday-Sunday week,
    per estate. Returns the ids to tick (never deletes)."""
    keep = {}
    for u in uploads:
        k = (u.estate_id, scoring.week_key(u.week_ending))
        if k not in keep or (u.week_ending, u.created_at) > (keep[k].week_ending, keep[k].created_at):
            keep[k] = u
    keep_ids = {u.id for u in keep.values()}
    return [u.id for u in uploads if u.id not in keep_ids]


# ── scan health ───────────────────────────────────────────────────────────
def parse_scan_health(path: str) -> dict:
    """Per asset: credential plugin sightings + output for reasons."""
    devices = {}
    rows = 0
    max_rows = get_settings().VM_MAX_ROWS
    for idx, row in enumerate(tc.iter_rows(path, caps={"output": 32001}), start=1):
        if idx > max_rows:
            raise ValueError(f"The export has more than {max_rows:,} rows; split it and upload the parts")
        pid = tc.plugin_id(row)
        if pid not in tc.CREDENTIAL_PLUGINS:
            continue
        rows += 1
        aid = tc.first(row, "asset.id") or tc.machine_name(row, idx)
        d = devices.get(aid)
        if d is None:
            name = tc.machine_name(row, idx)
            d = devices[aid] = {
                "host": name[:255], "short_key": tc.device_key(name),
                "ipv4": tc.first(row, "asset.display_ipv4_address")[:64] or None,
                "fqdn": tc.first(row, "asset.display_fqdn")[:255] or None,
                "host_type": tc.host_type(row), "os": tc.first(row, "asset.operating_system")[:255] or None,
                "asset_owner": tc.tag_value(row, "assetowner"),
                "last_auth": _iso(tc.parse_day(row.get("asset.last_authenticated_scan_time"))),
                "plugins": [], "reasons": {}}
        seen = tc.parse_day(tc.first(row, "last_seen", "last_found"))
        if not seen:
            continue
        d["plugins"].append({"pid": pid, "seen": seen.isoformat(),
                             "first": _iso(tc.parse_day(tc.first(row, "first_observed", "first_found"))),
                             "state": tc.state(row)})
        if tc.state(row) != "F" and pid not in d["reasons"]:
            r = scan_health.reason(pid, row.get("output") or "")
            if r:
                d["reasons"][pid] = r[:500]
    return {"v": STAGING_VERSION, "rows": rows, "devices": devices}


def assign_scan_devices(devices: dict, estates: list) -> tuple[dict, list]:
    """Spec 6.9: match by fingerprint first, then AssetOwner tag."""
    fp = {e.id: set((e.fingerprint or "").split(",")) - {""} for e in estates}
    tags = {}
    for e in estates:
        for t in e.asset_owner_tags or []:
            tags[str(t).strip().lower()] = e.id
    out, unmatched = {}, []
    for aid, d in devices.items():
        h = detection.fnv1a32(aid)
        est = next((eid for eid, s in fp.items() if h in s), None)
        if est is None and d.get("asset_owner"):
            est = tags.get(d["asset_owner"].strip().lower())
        if est is None:
            unmatched.append(d["host"])
            continue
        out.setdefault(est, {})[aid] = d
    return out, unmatched


def commit_scan_health(db: Session, estate: ClientEstate, week: date, file_names: list, devices: dict,
                       user_id: str, batch_id: str) -> VmUpload:
    replaced = db.query(VmUpload).filter(VmUpload.estate_id == estate.id, VmUpload.kind == "scan_health",
                                         VmUpload.week_ending == week, VmUpload.is_current.is_(True)).first()
    if replaced:
        replaced.is_current = False
        db.flush()
    counts = {"Server": Counter(), "Desktop": Counter()}
    up = VmUpload(tenant_id=estate.tenant_id, estate_id=estate.id, kind="scan_health", week_ending=week,
                  file_name=", ".join(file_names)[:500], is_current=True,
                  replaces_upload_id=replaced.id if replaced else None, uploaded_by=user_id, batch_id=batch_id)
    db.add(up)
    db.flush()
    rows = []
    for aid, d in devices.items():
        plugins = [{**p, "seen": _d(p["seen"]), "first": _d(p["first"])} for p in d["plugins"]]
        status, effective = scan_health.classify(plugins, _d(d["last_auth"]), week)
        cred_seen = max((p["seen"] for p in plugins if p["state"] != "F"), default=None)
        if d["host_type"] in ("S", "D"):
            counts["Server" if d["host_type"] == "S" else "Desktop"][status] += 1
        rows.append({"id": _uuid(), "tenant_id": estate.tenant_id, "estate_id": estate.id, "upload_id": up.id,
                     "tenable_asset_id": aid[:64], "host": d["host"], "short_key": d["short_key"],
                     "ipv4": d["ipv4"], "fqdn": d["fqdn"], "host_type": d["host_type"], "os": d["os"],
                     "last_auth": _d(d["last_auth"]), "last_cred_seen": cred_seen, "status": status,
                     "reasons": d["reasons"], "plugins": d["plugins"], "created_at": _now(), "updated_at": _now()})
    for chunk in _chunks(rows, 2000):
        db.execute(pg_insert(ScanHealthDevice.__table__).values(chunk))
    up.counts = {k: dict(v) for k, v in counts.items()}
    up.counts["devices"] = len(rows)
    return up


def preview_scan_health_batch(db: Session, batch: VmUploadBatch, estates: list):
    """Parse every file, merge devices (one file may hold several estates),
    assign each device to an estate and summarise per estate (spec 8.2 loader)."""
    merged, items, files = {}, [], []
    for item in batch.items:
        item = dict(item)
        try:
            parsed = parse_scan_health(item["path"])
            if not parsed["rows"]:
                raise ValueError("No credential-check plugin rows found (is this the Scan health export?)")
            for aid, d in parsed["devices"].items():
                cur = merged.setdefault(aid, {**d, "plugins": [], "reasons": {}})
                cur["plugins"].extend(d["plugins"])
                for k, v in d["reasons"].items():
                    cur["reasons"].setdefault(k, v)
                if d.get("last_auth") and (not cur.get("last_auth") or d["last_auth"] > cur["last_auth"]):
                    cur["last_auth"] = d["last_auth"]
            item.update(status="ready", rows=parsed["rows"], devices=len(parsed["devices"]))
            files.append(item["file_name"])
        except Exception as e:  # noqa: BLE001
            item.update(status="error", error=str(e)[:300] if isinstance(e, ValueError)
                        else "The file could not be read as a Tenable CSV export.")
        finally:
            if item.get("path") and os.path.exists(item["path"]):
                os.unlink(item["path"])
            item["path"] = None
        items.append(item)
    by_estate, unmatched = assign_scan_devices(merged, estates)
    staging = staging_dir(batch.id) / "scan_health.json.gz"
    _dump(staging, {"by_estate": by_estate, "files": files})
    summary = []
    codes = {e.id: e.code for e in estates}
    for eid, devs in by_estate.items():
        c = Counter()
        for d in devs.values():
            plugins = [{**p, "seen": _d(p["seen"]), "first": _d(p["first"])} for p in d["plugins"]]
            c[scan_health.classify(plugins, _d(d["last_auth"]), batch.week_ending)[0]] += 1
        summary.append({"estate_id": eid, "estate_code": codes.get(eid), "devices": len(devs), "statuses": dict(c)})
    batch.items = items + [{"kind": "summary", "staging": str(staging), "estates": summary,
                            "unmatched": len(unmatched), "unmatched_sample": unmatched[:20]}]
    batch.status = "preview"


_FINDING_COLS = ["id", "tenant_id", "estate_id", "upload_id", "asset_id", "finding_key", "plugin_id", "state",
                 "first_seen", "resurfaced", "last_fixed", "last_seen", "age_days", "port", "risk_modified",
                 "sla_start", "severity", "scanner_detail", "created_at", "updated_at"]


def _bulk_insert_findings(db: Session, rows: list):
    """psycopg2 execute_values: ~10x faster than compiling multi-row INSERTs."""
    if not rows:
        return
    from psycopg2.extras import execute_values

    cur = db.connection().connection.cursor()
    try:
        execute_values(cur, f"INSERT INTO vm_findings ({', '.join(_FINDING_COLS)}) VALUES %s",
                       [tuple(r[c] for c in _FINDING_COLS) for r in rows], page_size=5000)
    finally:
        cur.close()


# ── helpers ───────────────────────────────────────────────────────────────
def _chunks(rows, n):
    for i in range(0, len(rows), n):
        yield rows[i:i + n]


def _uuid():
    import uuid
    return str(uuid.uuid4())


def _now():
    return datetime.now(timezone.utc)
