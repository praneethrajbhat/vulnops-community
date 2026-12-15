"""Bounded history windows must give exactly the same numbers as the full history."""
from datetime import date, timedelta

import pytest

from app.services.vm import analysis
from app.services.vm.scope import build_ctx
from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host

HOSTS = [host(f"h{i}") for i in range(6)] + [host(f"d{i}", "desktop") for i in range(4)]


def week_rows(w: int):
    """Churn: findings disappear (inferred fix), get FIXED (explicit), reopen, appear."""
    rows = []
    wk = date(2026, 9, 4) + timedelta(days=7 * w)
    for i, h in enumerate(HOSTS):
        for p in range(6):
            key = f"k{i}-{p}"
            phase = (i + p + w) % 5
            if phase == 0:
                continue                                    # absent this week
            if phase == 1:
                rows.append(finding(key, h, str(100000 + p), ["Critical", "High", "Medium", "Low"][p % 4],
                                    state="FIXED", first="2026-08-01", fixed=(wk - timedelta(days=2)).isoformat()))
            else:
                rows.append(finding(key, h, str(100000 + p), ["Critical", "High", "Medium", "Low"][p % 4],
                                    first=(date(2026, 8, 1) + timedelta(days=3 * p)).isoformat()))
    return wk, rows


@pytest.fixture
def history(client, db, org):
    h = org["h"]["admin"]
    for w in range(7):
        wk, rows = week_rows(w)
        weekly(client, h, wk.isoformat(), "corp.csv", rows)
    db.expire_all()
    ctx = build_ctx(db, org["users"]["admin"], org["tenant"].id)
    return ctx, ctx.select("CORP")


@pytest.mark.parametrize("period,start,end", [("7d", None, None), ("30d", None, None), ("90d", None, None),
                                              ("custom", "2026-09-20", "2026-10-10"),
                                              ("custom", "2026-09-04", "2026-09-04")])
def test_windowed_history_equals_full_history(history, db, period, start, end):
    ctx, sel = history
    anchor = analysis.anchor_week(db, sel)
    p_start, p_end = analysis.period_range(period, anchor, start, end)
    full = analysis.estate_history(db, ctx, sel)
    win = analysis.estate_history(db, ctx, sel, since=p_start)
    for eid in full:
        def in_period_fixes(h):
            return sorted((f["finding_key"], f["fixed_on"], f["kind"]) for f in analysis.compute_fixes(h)
                          if p_start <= f["fixed_on"] <= p_end)

        def in_period_points(h):
            return [p for p in analysis.trend(h) if p_start <= p["week_ending"] <= p_end]

        assert in_period_fixes(win[eid]) == in_period_fixes(full[eid])
        assert in_period_points(win[eid]) == in_period_points(full[eid])
        assert len(win[eid]) <= len(full[eid])
    assert sum(len(h) for h in win.values()) <= sum(len(h) for h in full.values())
    if period == "7d":   # a short period loads only the baseline + last upload
        assert all(len(h) == 2 for h in win.values())
