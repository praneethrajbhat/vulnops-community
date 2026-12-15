"""Severity normalization, finding age, and risk prioritization."""
from datetime import date, timedelta
from typing import Optional

CLASSES = ("Critical", "High", "Medium", "Low", "Info")
EPSS_HIGH = 0.1


def epss_fraction(v: Optional[float]) -> float:
    """EPSS as a 0-1 probability (a value above 1 is read as a percentage)."""
    if v is None:
        return 0.0
    return v / 100.0 if v > 1 else v


def is_exploitable(kev, epss: Optional[float], epss_min: float = EPSS_HIGH) -> bool:
    """Exploitable = on the CISA KEV list, or EPSS >= the threshold."""
    return bool(kev) or epss_fraction(epss) >= epss_min

# Age matrix buckets, oldest first: (label, min_age, max_age or None)
MATRIX_BUCKETS = [("181+", 181, None), ("91-180", 91, 180), ("61-90", 61, 90), ("31-60", 31, 60),
                  ("15-30", 15, 30), ("8-14", 8, 14), ("0-7", 0, 7)]
# Tenable dashboard buckets, by days since first seen
TENABLE_BUCKETS = [("90+ Days", 91, None), ("61-90", 61, 90), ("31-60", 31, 60), ("15-30", 15, 30),
                   ("8-14", 8, 14), ("0-7", 0, 7)]

_SEV_ALIASES = {"critical": "Critical", "4": "Critical", "high": "High", "3": "High",
                "medium": "Medium", "2": "Medium", "low": "Low", "1": "Low",
                "info": "Info", "informational": "Info", "none": "Info", "0": "Info"}


def normalize_severity(value) -> str:
    return _SEV_ALIASES.get(str(value or "").strip().lower(), "Info")


def first_active_date(first_seen: Optional[date], resurfaced: Optional[date], snapshot_day: date,
              age_days: Optional[int]) -> Optional[date]:
    """Resurfaced date if later than first seen, else first seen, else day - age."""
    if resurfaced and (not first_seen or resurfaced > first_seen):
        return resurfaced
    if first_seen:
        return first_seen
    if age_days is not None:
        return snapshot_day - timedelta(days=int(age_days))
    return None


def age(snapshot_day: date, start: Optional[date]) -> Optional[int]:
    return None if start is None else (snapshot_day - start).days


def priority(severity: str, cvss: Optional[float], epss: Optional[float]) -> str:
    cvss = cvss or 0.0
    epss = epss_fraction(epss)
    if severity == "Critical" or cvss >= 9:
        return "P1"
    if severity == "High" or epss >= 0.5:
        return "P2"
    if severity == "Medium" and (cvss >= 7 or epss >= EPSS_HIGH):
        return "P3"
    return "P4"


def matrix_bucket(age_days: Optional[int]) -> Optional[str]:
    if age_days is None:
        return None
    a = max(0, age_days)
    for label, lo, hi in MATRIX_BUCKETS:
        if a >= lo and (hi is None or a <= hi):
            return label
    return None


def tenable_bucket(days_since_first_seen: Optional[int]) -> Optional[str]:
    if days_since_first_seen is None:
        return None
    a = max(0, days_since_first_seen)
    for label, lo, hi in TENABLE_BUCKETS:
        if a >= lo and (hi is None or a <= hi):
            return label
    return None


def week_key(d: date) -> date:
    """Monday of d's week (spec 6.10, UTC weekdays, Monday = start)."""
    return d - timedelta(days=d.weekday())
