"""
Tenable CSV reading (spec 3.1, 3.2, 4.2, 4.3). Pure, streaming.

`iter_rows(path)` yields dict rows without loading the file into memory
(csv module over a text stream). Long text fields are capped while reading:
2,000 chars by default, 20,000 for asset.tags, overridable per call (e.g.
{"output": 32001} for Scan health files).
"""
import csv
import ipaddress
import json
import re
from datetime import date, datetime
from typing import Iterator, Optional

csv.field_size_limit(64 * 1024 * 1024)

DEFAULT_CAP = 2000
FIELD_CAPS = {"asset.tags": 20000, "definition.cve": 20000}   # long Linux advisory CVE lists (Addendum 1)

CREDENTIAL_PLUGINS = {"141118", "110095", "110723", "104410", "117885", "122502", "122503", "91822",
                      "21745", "117887", "110385", "19506"}

_STATE = {"ACTIVE": "A", "NEW": "N", "RESURFACED": "R", "REOPENED": "R", "FIXED": "F"}


def iter_rows(path: str, caps: Optional[dict] = None) -> Iterator[dict]:
    caps = {**FIELD_CAPS, **(caps or {})}
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for raw in reader:
            row = {}
            for k, v in raw.items():
                if k is None:
                    continue
                k = k.strip()
                v = (v or "")
                cap = caps.get(k, DEFAULT_CAP)
                row[k] = v[:cap] if len(v) > cap else v
            yield row


def header(path: str) -> list:
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        return [h.strip() for h in next(csv.reader(fh), [])]


# ── field helpers ─────────────────────────────────────────────────────────
def first(row: dict, *keys) -> str:
    for k in keys:
        v = (row.get(k) or "").strip()
        if v:
            return v
    return ""


def parse_day(value: str) -> Optional[date]:
    v = (value or "").strip()
    if not v:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%f%z",
                "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y %H:%M"):
        try:
            return datetime.strptime(v, fmt).date()
        except ValueError:
            continue
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", v)
    if m:
        try:
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return None
    return None


def parse_float(value: str) -> Optional[float]:
    try:
        return float(str(value).strip()) if str(value or "").strip() != "" else None
    except ValueError:
        return None


def parse_bool(value: str) -> bool:
    return str(value or "").strip().lower() in ("true", "1", "yes", "y")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def tags(row: dict) -> list:
    raw = row.get("asset.tags") or ""
    if not raw.strip():
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except ValueError:
        return []


def tag_value(row: dict, category_norm: str) -> Optional[str]:
    """Value of the tag whose category normalises to category_norm
    (so 'HostType' and 'Host Type' both match 'hosttype')."""
    for t in tags(row):
        if not isinstance(t, dict):
            continue
        cat = re.sub(r"[^a-z]", "", str(t.get("category", "")).lower())
        if cat == category_norm:
            return str(t.get("value", "")).strip() or None
    return None


def tag_values(row: dict, category_norm: str) -> list:
    """Every value of tags whose category normalises to category_norm (lower-case)."""
    out = []
    for t in tags(row):
        if isinstance(t, dict) and re.sub(r"[^a-z]", "", str(t.get("category", "")).lower()) == category_norm:
            v = str(t.get("value", "")).strip().lower()
            if v and v not in out:
                out.append(v)
    return out


# ── host naming / type (spec 4.3) ─────────────────────────────────────────
def _short(name: str) -> str:
    return name.split(".")[0]


def machine_name(row: dict, row_index: int = 0) -> str:
    nb = (row.get("asset.netbios_name") or "").strip()
    if nb:
        nb = nb.split("\\")[-1].upper()
        if nb and not is_ip(nb):
            return nb
    for k in ("asset.name", "asset.host_name", "asset.display_fqdn"):
        v = (row.get(k) or "").strip()
        if v and not is_ip(v):
            return _short(v)
    for k in ("asset.display_fqdn", "asset.host_name", "asset.netbios_name",
              "asset.display_ipv4_address", "asset.display_ipv6_address", "asset.name"):
        v = (row.get(k) or "").strip()
        if v:
            return v
    return f"asset-{row_index}"


def aliases(row: dict, display: str) -> str:
    out = []
    for k in ("asset.netbios_name", "asset.name", "asset.host_name", "asset.display_fqdn"):
        v = (row.get(k) or "").strip()
        if v and v != display and v not in out:
            out.append(v)
    return "|".join(out)[:300]


def device_key(name: str) -> str:
    """decomKey: lower-case short name; IPs kept whole."""
    n = (name or "").strip().lower()
    if not n:
        return ""
    n = n.split("\\")[-1]
    return n if is_ip(n) else n.split(".")[0]


_DESKTOP_WORDS = ("desktop", "workstation", "laptop", "client", "euc")


def host_type(row: dict) -> str:
    tag = tag_value(row, "hosttype")
    if tag:
        t = tag.lower()
        if "server" in t:
            return "S"
        if any(w in t for w in _DESKTOP_WORDS):
            return "D"
        return "O"
    os_name = (row.get("asset.operating_system") or "").lower()
    if "server" in os_name:
        return "S"
    if re.search(r"windows\s*(7|8|10|11)\b", os_name) or "mac os" in os_name or "macos" in os_name:
        return "D"
    return "O"


# ── finding normalisation (spec 3.1) ──────────────────────────────────────
def cvss(row: dict) -> tuple[Optional[float], str]:
    for key, src in (("definition.cvss3.base_score", "3"), ("definition.cvss4.base_score", "4"),
                     ("definition.cvss2.base_score", "2")):
        v = parse_float(row.get(key))
        if v is not None:
            return v, src
    return None, ""


def state(row: dict) -> str:
    return _STATE.get((row.get("state") or "").strip().upper(), "A")


def risk_modified(row: dict) -> Optional[str]:
    v = (row.get("risk_modified") or "").strip().upper()
    return {"ACCEPTED": "A", "RECAST": "R"}.get(v)


def plugin_id(row: dict) -> str:
    return first(row, "definition.id", "plugin.id", "plugin_id")


def finding_id(row: dict, idx: int) -> str:
    return first(row, "id", "finding_id") or f"row-{idx}"


def severity_raw(row: dict) -> str:
    return first(row, "severity", "definition.severity")


def exploit(row: dict) -> bool:
    ease = (row.get("definition.exploitability_ease") or "").lower()
    return ("available" in ease and "no " not in ease) or parse_bool(row.get("definition.exploited_by_malware"))
