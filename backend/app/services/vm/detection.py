"""
Estate detection and upload checks (spec 4.1, 4.4, 4.5, 4.6). Pure functions.
"""
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Iterable, Optional

CONTENT_THRESHOLD = 0.30


def fnv1a32(text: str) -> str:
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return f"{h:08x}"


def fingerprint(asset_ids: Iterable[str]) -> str:
    return ",".join(sorted({fnv1a32(a) for a in asset_ids if a}))


@dataclass
class EstateRef:
    id: str
    code: str
    sort_order: int
    filename_hints: list
    fingerprint: set = field(default_factory=set)


def _detection_order(estates):
    # Check longer overlapping estate codes first, then sort order.
    return sorted(estates, key=lambda e: (-len(e.code), e.sort_order))


def by_filename(file_name: str, estates: list) -> Optional[EstateRef]:
    tokens = [t for t in re.split(r"[^a-z0-9]+", (file_name or "").lower()) if t]
    for e in _detection_order(estates):
        hints = {h.lower() for h in e.filename_hints}
        if any(t in hints for t in tokens):
            return e
    return None


def by_content(asset_ids: Iterable[str], estates: list) -> tuple[Optional[EstateRef], float, dict]:
    hashes = {fnv1a32(a) for a in asset_ids if a}
    scores = {}
    if not hashes:
        return None, 0.0, scores
    for e in estates:
        if e.fingerprint:
            scores[e.code] = len(hashes & e.fingerprint) / len(hashes)
    if not scores:
        return None, 0.0, scores
    code, best = max(scores.items(), key=lambda kv: kv[1])
    if best < CONTENT_THRESHOLD:
        return None, best, scores
    return next(e for e in estates if e.code == code), best, scores


def detect(file_name: str, asset_ids: list, estates: list) -> dict:
    """Outcome per spec 4.4: assets | assets-not-name | name | none."""
    content, overlap, scores = by_content(asset_ids, estates)
    name = by_filename(file_name, estates)
    if content:
        method = "assets" if (name is None or name.code == content.code) else "assets-not-name"
        chosen = content
    elif name:
        method, chosen = "name", name
    else:
        method, chosen = "none", None
    return {"method": method, "estate_id": chosen.id if chosen else None,
            "estate_code": chosen.code if chosen else None,
            "content_estate_code": content.code if content else None,
            "name_estate_code": name.code if name else None,
            "overlap": round(overlap, 3), "scores": {k: round(v, 3) for k, v in scores.items()}}


def keep_from(week_ending: date, previous_upload: Optional[date]) -> date:
    """FIXED rows are kept only if last_fixed >= this (spec 4.5)."""
    a = week_ending - timedelta(days=60)
    if previous_upload is None:
        return a
    return max(a, previous_upload - timedelta(days=14))


def checks(stats: dict, *, detection: dict, chosen_estate_id: Optional[str], confirm_override: bool,
           confirm_no_open: bool, existing_same_week: bool, latest_week: Optional[date],
           week_ending: date) -> tuple[list, list]:
    """Return (warnings, blockers) per spec 4.6."""
    w, b = [], []
    content_code = detection.get("content_estate_code")
    if detection.get("method") == "assets-not-name":
        w.append(f"File name suggests {detection.get('name_estate_code')} but the assets match "
                 f"{content_code}.")
    if existing_same_week:
        w.append("This estate already has an upload for this week ending date; saving replaces it "
                 "(undo available).")
    sev = stats.get("by_severity", {})
    if stats.get("rows", 0) and len([s for s, n in sev.items() if n]) == 1:
        w.append("Every finding has the same severity: the export's severity filter is probably wrong.")
    if stats.get("has_cve_column") == 0:
        w.append("No definition.cve column: CVE searches cannot match this upload. Add the CVE column to the "
                 "Tenable export.")
    if stats.get("cve_truncated"):
        w.append(f"{stats['cve_truncated']} plugin(s) list more than 8,000 characters of CVEs; the list is kept "
                 "up to 8,000 characters (cut at a CVE boundary).")
    if stats.get("other_rows"):
        w.append(f"{stats['other_rows']} rows are on devices that are neither Server nor Desktop; "
                 "they are stored but left out of every count.")
    if not stats.get("has_state_column"):
        w.append("No state column: everything counts as open and fixes can only be inferred.")
    elif not stats.get("fixed_rows"):
        w.append("No Fixed rows: fixes will be inferred from findings that disappear.")
    if latest_week and week_ending < latest_week:
        w.append("This date is older than the estate's latest upload; it is inserted into history in "
                 "date order.")
    if not chosen_estate_id:
        b.append("No estate chosen.")
    elif content_code and detection.get("estate_id") and chosen_estate_id != detection.get("estate_id") \
            and not confirm_override:
        b.append("The chosen estate differs from the content match; tick the confirmation to save anyway.")
    if stats.get("rows", 0) and not stats.get("open_active_new") and not confirm_no_open:
        b.append("No Active or New findings at all: the export is almost certainly filtered on Last "
                 "Fixed. Re-export with Last Seen, not Last Fixed (or tick 'This estate really has no "
                 "open findings').")
    return w, b
