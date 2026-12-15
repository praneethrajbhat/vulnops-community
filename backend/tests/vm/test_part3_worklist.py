"""Server worklist trims are scoped workflow state across immutable snapshots."""
import io

from openpyxl import load_workbook

from app.models.vm import VmFinding
from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host


def test_worklist_lifecycle_scope_and_export(client, db, org):
    admin, reader, foreign = (org["h"][role] for role in ("admin", "eng", "other"))
    srv, desktop = host("server"), host("desktop", "desktop")
    rows = [finding("stable", srv, "123456", first="2026-08-01", kev="true"),
            finding("second", srv, "123457"), finding("desktop", desktop, "123458")]
    weekly(client, admin, "2026-10-30", "corp.csv", rows)

    base = "/api/vm/worklist"
    params = {"estates": "CORP", "period": "all"}
    find = lambda auth=admin, **filters: client.get(base, headers=auth, params=params | filters).json()["servers"]
    server, = find(age=90, exploitable=True, high_priority=True, q="123456")
    path = f"{base}/servers/{server['id']}"
    fid = server["findings"][0]["id"]
    eng = org["users"]["eng"]
    assert client.put(f"/api/vm/access/{eng.id}", headers=admin, json={"grants": [
        {"estate_id": org["estates"]["CORP"], "access": "read"},
    ]}).status_code == 200
    assert not find(reader)[0]["writable"] and find(foreign) == []
    for auth, code in ((reader, 403), (foreign, 404)):
        assert client.patch(path, headers=auth, json={"status": "Done"}).status_code == code
        assert client.put(path + "/trim", headers=auth, json={"reason": "Other"}).status_code == code
    assert client.patch(path, headers=admin, json={"status": "Waiting", "note": "=2+2"}).status_code == 200
    assert client.put(path + "/trim", headers=admin, json={"finding_id": fid}).status_code == 422
    assert client.put(path + "/trim", headers=admin, json={"finding_id": fid, "reason": "Other"}).status_code == 200
    assert [f["plugin_id"] for f in find(status="Waiting")[0]["findings"]] == ["123457"]
    assert len(find(show_trimmed=True)[0]["findings"]) == 2
    weekly(client, admin, "2026-11-06", "corp.csv", rows)
    assert [f["plugin_id"] for f in find()[0]["findings"]] == ["123457"]
    assert db.query(VmFinding).count() == 6
    book = client.get(base + "/export", headers=admin, params=params | {"show_trimmed": True})
    assert book.status_code == 200
    sheet = load_workbook(io.BytesIO(book.content)).active
    assert str(sheet["F2"].value) == "123457" and sheet["F3"].value is None
    assert sheet["E2"].data_type == "s"
    new_id = next(f["id"] for f in find(show_trimmed=True)[0]["findings"] if f["plugin_id"] == "123456")
    assert client.put(path + "/trim", headers=admin, json={"finding_id": new_id, "restore": True}).status_code == 200
    assert len(find()[0]["findings"]) == 2
    assert client.put(path + "/trim", headers=admin, json={"reason": "Cannot be fixed"}).status_code == 200
    assert find() == [] and find(show_trimmed=True)[0]["trim"] == "Cannot be fixed"
    assert client.put(path + "/trim", headers=admin, json={"restore": True}).status_code == 200
    assert len(find()[0]["findings"]) == 2
    assert db.query(VmFinding).count() == 6
