"""
Risk register rules (spec 7.3). Pure functions.

Columns support generic risk-register imports. "Days since last review"
and "Needs review" are calculated, never stored. A plugin link counts as
accepted only when its risk's Response is an acceptance.
"""
import re
from datetime import date, datetime
from typing import Optional

RK_COLS = [
    ("risk_id", "Risk ID"), ("date_logged", "Date logged"), ("risk_type", "Risk Type"),
    ("business_area", "Business area"), ("owner", "Owner"), ("asset", "Asset"),
    ("description", "Risk description"), ("effect", "Effect of risk occurring"),
    ("impact", "Impact"), ("likelihood", "Likelihood"), ("score", "Risk Level Score"),
    ("response", "Response"), ("response_rationale", "Response Rationale"),
    ("proposed_controls", "Proposed Controls"), ("justification", "Justification"),
    ("monitoring", "Monitoring/Measurement Method"), ("status", "Status"),
    ("comments", "Comments/Additional Information"), ("last_reviewed", "Date last reviewed"),
    ("review_period", "Review period"), ("service", "Service"),
    ("action_owner", "Action Owner"),
]
CALCULATED = [("days_since_review", "Days since last review"), ("needs_review", "Needs review")]
IMPACT_LEVELS = ["Negligible", "Minor", "Moderate", "Major", "Severe"]
KEYS = [k for k, _ in RK_COLS]
_LABEL_TO_KEY = {re.sub(r"[^a-z]", "", label.lower()): key for key, label in RK_COLS}
# Accept legacy workbook headings while presenting generic labels.
_LABEL_TO_KEY["servicetower"] = "service"


def is_acceptance(response: Optional[str]) -> bool:
    r = (response or "").strip().lower()
    return r.startswith(("accept", "tolerat")) or r in {
        "risk accepted by client (retain)", "risk accepted - time-bound exception (retain)",
    }


def parse_date(value) -> Optional[date]:
    if isinstance(value, date):
        return value
    v = str(value or "").strip()
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%d %b %Y", "%d %B %Y", "%m/%d/%Y"):
        try:
            return datetime.strptime(v, fmt).date()
        except ValueError:
            continue
    return None


def review_period_days(period: Optional[str]) -> Optional[int]:
    p = (period or "").strip().lower()
    if not p:
        return None
    named = {"monthly": 30, "quarterly": 91, "biannually": 182, "six monthly": 182, "half yearly": 182,
             "annually": 365, "annual": 365, "yearly": 365}
    if p in named:
        return named[p]
    m = re.match(r"(\d+)\s*(day|week|month|year)s?", p)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        return n * {"day": 1, "week": 7, "month": 30, "year": 365}[unit]
    return None


def calculated(fields: dict, today: date) -> dict:
    last = parse_date(fields.get("last_reviewed"))
    days = (today - last).days if last else None
    period = review_period_days(fields.get("review_period"))
    needs = None
    if period is not None:
        needs = days is None or days > period
    return {"days_since_review": days, "needs_review": needs}


def parse_pasted(text: str) -> list[dict]:
    """Tab-separated rows pasted from the spreadsheet, with or without header."""
    rows = [r for r in (text or "").splitlines() if r.strip()]
    if not rows:
        return []
    first = [c.strip() for c in rows[0].split("\t")]
    header_keys = [_LABEL_TO_KEY.get(re.sub(r"[^a-z]", "", c.lower())) for c in first]
    has_header = sum(1 for k in header_keys if k) >= 3
    keys = header_keys if has_header else KEYS
    out = []
    for r in rows[1:] if has_header else rows:
        cells = r.split("\t")
        rec = {k: cells[i].strip() for i, k in enumerate(keys) if k and i < len(cells) and cells[i].strip()}
        if rec.get("risk_id"):
            out.append(rec)
    return out
