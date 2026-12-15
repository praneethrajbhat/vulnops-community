"""
Inventory imports (spec 3.3, 3.4). Pure parsing; persistence is in the API.

Master Server List workbook sheets (case-insensitive): Master, Service Owners,
Decomissioned / Decommissioned, AWS Data. Azure VM inventory: CSV.
"""
import csv
import io
import re
from typing import Optional

from openpyxl import load_workbook

MASTER_FIELDS = {
    "domain": ["domain"], "business": ["business"], "name": ["server name", "servername", "name"],
    "role": ["server role", "role"], "pv": ["physical / virtual", "physical/virtual", "physical virtual"],
    "host": ["physical host / cluster", "physical host/cluster", "physical host"], "location": ["location"],
    "division": ["division"], "os": ["operating system", "os"], "ip": ["server ip address", "ip address", "ip"],
    "backup": ["backup required", "backup"], "notes": ["notes"], "patch": ["patch group"],
    "patch_new": ["new patch group"], "critical": ["critical system"], "sql": ["sql"],
    "service": ["service"], "owner": ["service owner", "owner"], "subscription": ["subscription"],
}
AWS_FIELDS = {
    "name": ["name"], "state": ["state", "instance state"], "os": ["os", "platform", "operating system"],
    "instance_type": ["instance type", "type"], "private_ip": ["private ip", "private ip address", "private ipv4"],
    "public_ip": ["public ip", "public ip address", "public ipv4"], "account": ["account", "account name"],
    "region": ["region"], "launch_time": ["launch time", "launch date"], "instance_id": ["instance id", "instanceid"],
}


def _norm(h) -> str:
    return re.sub(r"\s+", " ", str(h or "").strip().lower())


def _map_header(header: list, fields: dict) -> dict:
    normed = [_norm(h) for h in header]
    out = {}
    for key, names in fields.items():
        for n in names:
            if n in normed:
                out[key] = normed.index(n)
                break
    return out


def _cell(v) -> str:
    if v is None:
        return ""
    if hasattr(v, "isoformat"):
        return v.isoformat()[:10]
    return str(v).strip()


MAX_ROWS = 50_000      # a Master Server List / accountability sheet is thousands of rows
MAX_COLS = 200


def _rows(ws):
    """Rows of a read-only worksheet, bounded in both directions.

    A forged <dimension> (e.g. A1:XFD1048576) makes openpyxl pad every row to the
    declared width, so iterate with max_col and stop after MAX_ROWS (Sweep 1 C4).
    """
    rows = []
    for i, r in enumerate(ws.iter_rows(values_only=True, max_col=MAX_COLS)):
        if i >= MAX_ROWS:
            raise ValueError(f"Sheet '{ws.title}' has more than {MAX_ROWS} rows")
        r = [_cell(c) for c in r]
        if any(r):
            rows.append(r)
    if not rows:
        return [], []
    # header = first row that maps at least two known columns
    return rows[0], rows[1:]


def _sheet(wb, *names) -> Optional[object]:
    wanted = {n.lower() for n in names}
    for ws in wb.worksheets:
        if ws.title.strip().lower() in wanted:
            return ws
    return None


def _records(header, body, fields) -> list:
    idx = _map_header(header, fields)
    out = []
    for r in body:
        rec = {k: (r[i] if i < len(r) else "") for k, i in idx.items()}
        if any(rec.values()):
            out.append(rec)
    return out


def parse_master_workbook(data: bytes) -> dict:
    wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    result = {"servers": [], "owners": [], "decom": [], "aws": [], "sheets_found": []}
    ws = _sheet(wb, "Master")
    if ws is None:
        raise ValueError("Sheet 'Master' not found")
    h, b = _rows(ws)
    result["servers"] = [r for r in _records(h, b, MASTER_FIELDS) if r.get("name")]
    result["sheets_found"].append("Master")
    ws = _sheet(wb, "Service Owners")
    if ws is not None:
        h, b = _rows(ws)
        result["owners"] = [r for r in _records(h, b, {"domain": ["domain"], "service": ["service"],
                                                       "owner": ["service owner", "owner"]}) if r.get("service")]
        result["sheets_found"].append("Service Owners")
    ws = _sheet(wb, "Decommissioned", "Decomissioned")
    if ws is not None:
        h, b = _rows(ws)
        result["decom"] = [r for r in _records(h, b, MASTER_FIELDS) if r.get("name")]
        result["sheets_found"].append(ws.title)
    ws = _sheet(wb, "AWS Data")
    if ws is not None:
        h, b = _rows(ws)
        result["aws"] = [r for r in _records(h, b, AWS_FIELDS) if r.get("name") or r.get("instance_id")]
        result["sheets_found"].append("AWS Data")
    return result


def parse_azure_csv(data: bytes) -> list:
    text = data.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    out = []
    for n, row in enumerate(reader):
        if n >= MAX_ROWS:
            raise ValueError(f"The CSV has more than {MAX_ROWS} rows")
        row = {(_norm(k)): (v or "").strip() for k, v in row.items() if k}
        name = next((row[k] for k in ("name", "vm name", "computer name", "computername", "server name")
                     if row.get(k)), "")
        if not name:
            continue
        ip = next((row[k] for k in ("private ip", "private ip address", "ip address", "ip") if row.get(k)), "")
        out.append({"name": name, "ip": ip, "data": row})
    return out
