"""Weekly remediation figures and fixed drill-down share scoped data."""
from datetime import date, timedelta

from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host


def test_trend_eight_weeks_and_fix_provenance(client, org):
    admin, foreign = org["h"]["admin"], org["h"]["other"]
    first_week = date(2026, 9, 18)
    a, b, c = host("server1"), host("server2"), host("server3")
    for i in range(8):
        latest = i == 7
        rows = [finding("kept", a, "120001", sev="Critical" if latest else "Medium")]
        if latest:
            rows.append(finding("new-asset", c, "120004"))
        else:
            rows.extend([finding("fixed", a, "120002"), finding("left", b, "120003")])
        week = first_week + timedelta(weeks=i)
        weekly(client, admin, str(week), "corp.csv", rows)

    base = "/api/vm/trend?estates=CORP&host_type=S"
    narrow = client.get(base + "&period=7d", headers=admin).json()["weeks"]
    wide = client.get(base + "&period=7d&minimum_weeks=true", headers=admin).json()["weeks"]
    assert len(wide) == 8
    assert narrow == wide[-1:]
    last = wide[-1]
    assert (last["open"], last["fixed"], last["new"], last["open_change"]) == (2, 1, 1, -1)
    assert (last["left_with_asset"], last["new_with_asset"], last["rerated"]) == (1, 1, 1)
    detail = f"/api/vm/trend/week?week={last['week']}&estates=CORP&host_type=S&details=true"
    assert [row["plugin_id"] for row in client.get(detail, headers=admin).json()["findings"]] == ["120002"]
    assert client.get(detail, headers=foreign).json()["findings"] == []

    for group, bucket in (("week", last["week"]), ("month", last["week"][:8] + "01")):
        fixed = f"/api/vm/fixed?host_type=S&estates=CORP&period=all&by={group}&bucket={bucket}"
        assert [r["plugin_id"] for r in client.get(fixed, headers=admin).json()["findings"]] == ["120002"]
        assert client.get(fixed, headers=foreign).json() == {"fixes": 0, "findings": []}
        assert client.get(fixed + "&column=Critical", headers=admin).json()["findings"] == []
