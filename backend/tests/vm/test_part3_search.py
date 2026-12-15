"""Scanner details and Scan health are scoped to the authorized estate."""
import json

from tests.vm.conftest import upload, weekly
from tests.vm.tenable_fixtures import COLUMNS, csv_bytes, finding, host


def test_detail_scope_and_patch_versions(client, org):
    admin, reader, foreign = (org["h"][role] for role in ("admin", "eng", "other"))
    first = finding("one", host("pc1", "desktop"), "110001",
                    name="Google Chrome < 130.0.1 Multiple Vulnerabilities", kev="true",
                    output="x" * 2100)
    first["definition.description"] = "<b>Synthetic scanner text</b>"
    first["definition.solution"] = "Install the update"
    second = finding("two", host("pc2", "desktop"), "110002",
                     name="Google Chrome < 130.0.2 Multiple Vulnerabilities")
    _, result = upload(client, admin, "2026-10-30", [
        ("corp.csv", csv_bytes([first, second], COLUMNS + ["definition.description", "definition.solution"])),
    ])
    assert result.json()["status"] == "saved"
    search = "/api/vm/search"
    rows = client.post(search, headers=admin, json={"estates": "CORP"}).json()["items"]
    row = next(r for r in rows if r["plugin_id"] == "110001")
    path = f"/api/vm/findings/{row['id']}"
    response = client.get(path, headers=admin)
    assert response.headers["cache-control"] == "private, no-store"
    detail = response.json()
    assert detail["description"] == first["definition.description"]
    assert detail["solution"] == first["definition.solution"]
    assert detail["output"] == "x" * 2000
    assert detail["kev"] and detail["exploitable"]
    assert "output" not in row
    groups = client.post(search, headers=admin, json={"estates": "CORP", "group_by": "patches"}).json()["items"]
    assert {pid for pid, _ in groups[0]["versions"]} == {"110001", "110002"}

    actor = org["users"]["eng"]
    grant = f"/api/vm/access/{actor.id}"
    for estate, status in (("CORP", 200), ("RND", 404)):
        assert client.put(grant, headers=admin, json={"grants": [
            {"estate_id": org["estates"][estate], "access": "read"},
        ]}).status_code == 200
        assert client.get(path, headers=reader).status_code == status
    assert client.get(path, headers=foreign).status_code == 404
    assert client.get(path).status_code in (401, 403)

    weekly(client, admin, "2026-10-30", "corp.csv", [second])
    assert client.get(path, headers=admin).status_code == 404


def test_scan_health_others(client, org):
    h = org["h"]["admin"]
    device = host("printer")
    device["asset.tags"] = json.dumps([{"category": "Host Type", "value": "Printer"}])
    weekly(client, h, "2026-10-30", "corp.csv", [finding("printer", device, "110001")])
    _, result = upload(client, h, "2026-10-30", [
        ("corp.csv", csv_bytes([finding("scan-printer", device, "110723", output="No credentials")])),
    ], kind="scan_health")
    assert result.json()["status"] == "saved"
    path = "/api/vm/scan-health/devices?estates=CORP&host_type="
    assert client.get(path + "S", headers=h).json()["devices"] == []
    rows = client.get(path + "O", headers=h).json()["devices"]
    assert len(rows) == 1 and rows[0]["host_type"] == "Other"
    assert client.get(path + "O", headers=org["h"]["other"]).json()["devices"] == []
