"""Part 3 filter and latest-only regressions with synthetic estates."""
import json

from app.services.vm import derived
from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host


def test_lite_summary_uses_only_latest_scoped_snapshot(client, org, monkeypatch):
    owner, foreign = org["h"]["admin"], org["h"]["other"]
    weekly(client, owner, "2026-10-23", "corp.csv", [finding("old", host("old"), "110001")])
    other = host("printer")
    other["asset.tags"] = json.dumps([{"category": "Host Type", "value": "Printer"}])
    weekly(client, owner, "2026-10-30", "corp.csv", [
        finding("current", host("current"), "110002", risk="Accepted"),
        finding("printer", other, "110003"),
    ])

    def history_is_for_advanced(*args, **kwargs):
        raise AssertionError("Lite must not read derived history")

    monkeypatch.setattr(derived, "history", history_is_for_advanced)
    url = "/api/vm/summary?lite=true&estates=CORP"
    applied = client.get(url, headers=owner).json()
    assert applied["as_at"] == "2026-10-30"
    assert applied["overall"]["open"] == 1
    assert applied["overall"]["accepted"] == 1
    assert applied["estates"][0]["fixed_in_period"] is None
    raw = client.get(url, headers=owner | {"X-VM-Rules": "raw"}).json()
    assert raw["overall"]["open"] == 2
    assert client.get(url, headers=foreign).json()["estates"] == []
    assert client.get(url + "&host_type=O", headers=owner).json()["overall"]["open"] == 1
    search = client.post("/api/vm/search", headers=owner, json={"estates": "CORP", "host_type": "O"}).json()
    assert [row["plugin_id"] for row in search["items"]] == ["110003"]
