"""
Scan health classification (spec 3.2, 6.9). Pure functions.

effectiveAuth = max(asset.last_authenticated_scan_time,
                    last_seen of any non-Fixed 141118 / 110095 / 117887 row)
A = asOf - effectiveAuth (infinite if none)
F = 104410 or 91822 seen (not Fixed) within 14 days of asOf
N = 110723 seen within 14 days
I = 117885 / 122502 / 122503 / 21745 / 110385 seen within 14 days
if A > 14: Credentials failing if F, else No credentials if N, else Not scanned recently
else:      Partly scanned if F or I, else Healthy
"""
import re
from datetime import date
from typing import Optional

GOOD = {"141118", "110095", "117887"}
FAIL = {"104410", "91822"}
NOCRED = {"110723"}
PARTIAL = {"117885", "122502", "122503", "21745", "110385"}
WINDOW = 14

HEALTHY = "Healthy"
PARTLY = "Partly scanned"
CRED_FAIL = "Credentials failing"
NO_CRED = "No credentials"
STALE = "Not scanned recently"
NO_RESULT = "No result"
STATUSES = [HEALTHY, PARTLY, CRED_FAIL, NO_CRED, STALE]
NOT_PROPERLY = {CRED_FAIL, NO_CRED, STALE}


def classify(plugins: list, last_auth: Optional[date], as_of: date) -> tuple[str, Optional[date]]:
    """plugins: [{"pid", "seen": date, "first": date|None, "state": "A|N|R|F"}]."""
    live = [p for p in plugins if p.get("state") != "F" and p.get("seen")]
    good_seen = [p["seen"] for p in live if p["pid"] in GOOD]
    candidates = [d for d in [last_auth, *good_seen] if d]
    effective = max(candidates) if candidates else None
    a = (as_of - effective).days if effective else None

    def recent(ids):
        return any(p["pid"] in ids and (as_of - p["seen"]).days <= WINDOW for p in live)

    f, n, i = recent(FAIL), recent(NOCRED), recent(PARTIAL)
    if a is None or a > WINDOW:
        return (CRED_FAIL if f else NO_CRED if n else STALE), effective
    return (PARTLY if (f or i) else HEALTHY), effective


def _domain_short(account: str) -> str:
    acct = account.strip()
    if "\\" in acct:
        dom, user = acct.split("\\", 1)
        return f"{dom.split('.')[0].lower()}\\{user}"
    return acct


def reason(pid: str, output: str) -> str:
    """Human reason text from plugin output (spec 6.9)."""
    out = (output or "").strip()
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    if pid == "104410":
        proto = re.search(r"Protocol\s*:\s*([A-Za-z]+)", out)
        port = re.search(r"Port\s*:\s*(\d+)", out)
        accounts = re.findall(r"User\s*:\s*'?([^'\n]+?)'?\s*$", out, re.M)
        accounts = list(dict.fromkeys(_domain_short(a) for a in accounts))
        err = next((l for l in lines if re.search(r"fail|denied|invalid|error", l, re.I)
                    and not l.lower().startswith(("user", "protocol", "port"))), "")
        head = " ".join(x for x in [proto.group(1).upper() if proto else "",
                                    port.group(1) if port else ""] if x)
        n = len(accounts)
        acc = f"{n} account{'s' if n != 1 else ''} rejected ({', '.join(accounts)})" if n else "login rejected"
        return f"{head + ': ' if head else ''}{acc}{'. ' + err if err else ''}"[:500]
    if pid == "141118":
        user = re.search(r"User\s*:\s*'?([^'\n]+?)'?\s*$", out, re.M)
        proto = re.search(r"Protocol\s*:\s*([A-Za-z]+)", out)
        port = re.search(r"Port\s*:\s*(\d+)", out)
        parts = " ".join(x for x in [proto.group(1).upper() if proto else "", port.group(1) if port else ""] if x)
        return f"Logged in as {_domain_short(user.group(1)) if user else 'unknown'}" + (f" over {parts}" if parts else "")
    if pid == "117885":
        user = re.search(r"User\s*:\s*'?([^'\n]+?)'?\s*$", out, re.M)
        stats = out.split("Error message statistics", 1)
        err = ""
        if len(stats) == 2:
            err = next((l.strip(" -:") for l in stats[1].splitlines() if l.strip(" -:")), "")
        return (f"Logged in as {_domain_short(user.group(1))}; " if user else "") + (err or "intermittent failures")
    return lines[0][:300] if lines else ""
