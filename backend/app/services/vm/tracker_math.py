"""
Tracker device maths (spec 6.8). Pure functions.

- devStart: devices with the vulnerability open when tracking started.
- fixed = start - still open from the starting set; "+N since start" =
  devices open now that were not in the start set.
- Auto Remediated: no device has it open after an upload.
- Mostly fixed: fewer than 10% of the start devices left when start < 100,
  7.5% for 100-200, 5% over 200 -> shown as Remediated with "N pending".
- Reopen: an upload more than 7 days after it was marked Remediated still
  shows it open (above the mostly-fixed line) -> Open again.
"""
from dataclasses import dataclass
from datetime import date
from typing import Optional

REMEDIATED = "Remediated"
REOPEN_AFTER_DAYS = 7


def threshold(start: int) -> float:
    if start < 100:
        return 0.10
    if start <= 200:
        return 0.075
    return 0.05


@dataclass
class DeviceState:
    start: int
    still_open_from_start: int
    fixed: int
    new_since_start: int
    open_now: int


def device_state(start_keys: set, open_now: set) -> DeviceState:
    still = len(start_keys & open_now)
    return DeviceState(start=len(start_keys), still_open_from_start=still, fixed=len(start_keys) - still,
                       new_since_start=len(open_now - start_keys), open_now=len(open_now))


def is_mostly_fixed(ds: DeviceState) -> bool:
    return ds.start > 0 and ds.open_now > 0 and ds.still_open_from_start < ds.start * threshold(ds.start)


def next_status(current: str, ds: DeviceState, upload_week: date, resolved_on: Optional[date],
                was_mostly_fixed: bool = False) -> tuple[str, bool]:
    """Return (status, mostly_fixed) after an upload."""
    if ds.open_now == 0:
        return REMEDIATED, False
    if is_mostly_fixed(ds):
        return REMEDIATED, True
    if was_mostly_fixed:
        return "Open", False           # went back over the line
    if current == REMEDIATED:
        if resolved_on is None or (upload_week - resolved_on).days > REOPEN_AFTER_DAYS:
            return "Open", False
        return REMEDIATED, False
    return current, False
