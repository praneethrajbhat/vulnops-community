"""Asset corrections preserve scanner identities and apply within each estate."""
from app.models.vm import VmAsset
from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host


def test_corrections_and_jetdirect_in_raw(client, db, org):
    admin, reader, foreign = (org["h"][role] for role in ("admin", "eng", "other"))
    printer = host("printer")
    printer["asset.operating_system"] = "HP JetDirect print server"
    device = host("desk01", "desktop")
    rows = [finding("a", printer, "123456"), finding("b", device, "123457")]
    weekly(client, admin, "2026-10-23", "corp.csv", rows)
    weekly(client, admin, "2026-10-30", "corp.csv", rows)
    corp = org["estates"]["CORP"]
    original = db.query(VmAsset).filter_by(estate_id=corp, tenable_asset_id="asset-desk01").one()
    path = "/api/vm/asset-corrections"
    grant = f"/api/vm/access/{org['users']['eng'].id}"
    assert client.put(grant, headers=admin, json={"grants": [{"estate_id": corp, "access": "read"}]}).status_code == 200
    patch = {"estate_id": corp, "device": "desk01", "display_name": "Synthetic alias", "host_type": "S"}
    for auth, code in ((reader, 403), (foreign, 404)):
        assert client.put(path, json=patch, headers=auth).status_code == code
    assert client.put(path, json=patch, headers=admin).json()["asset_id"] == original.id

    raw = admin | {"X-VM-Rules": "raw"}
    search = lambda headers, asset: client.post("/api/vm/search", headers=headers,
        json={"estates": "CORP", "host_type": asset}).json()["items"]
    assert [r["host"] for r in search(admin, "S")] == ["Synthetic alias"]
    assert [r["host"] for r in search(raw, "D")] == ["Synthetic alias"]
    for headers in (admin, raw):
        assert [r["plugin_id"] for r in search(headers, "O")] == ["123456"]
    direct = client.get("/api/vm/lookup", params={"q": original.ipv4}, headers=admin).json()
    assert direct["results"][0]["tenable"][0]["name"] == "Synthetic alias"
    trend = client.get("/api/vm/trend?estates=CORP&host_type=S&period=all", headers=admin).json()
    assert [row["open"] for row in trend["points"]] == [1, 1]
    assert client.get(path, headers=foreign).json()["corrections"] == []
    assert client.delete(path + f"/{original.id}/type", headers=reader).status_code == 403
    assert client.delete(path + f"/{original.id}/type", headers=admin).status_code == 200
    assert [r["host"] for r in search(admin, "D")] == ["Synthetic alias"]
    db.refresh(original)
    assert original.name == "DESK01" and original.host_type == "D"
