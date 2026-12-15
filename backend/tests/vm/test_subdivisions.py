from io import BytesIO
from uuid import uuid4
from zipfile import ZipFile

from openpyxl import load_workbook

from tests.vm.conftest import weekly
from tests.vm.tenable_fixtures import finding, host


def test_subdivision_precedence_scope_and_exports(client, org):
    owner, foreign, engineer = (org["h"][role] for role in ("admin", "other", "eng"))
    estate = org["estates"]["CORP"]
    first, second, empty = [str(uuid4()) for _ in range(3)]
    devices = [finding("keep", host("synthetic-labz"), "100001"),
               finding("hide", host("synthetic-azure"), "100002"),
               finding("ambiguous", host("ambiguous"), "100003"),
               finding("unmatched", host("unmatched"), "100004")]
    for week in ("2026-11-06", "2026-11-13"):
        weekly(client, owner, week, "corp.csv", devices)
    config = {"subdivisions": [{"id": first, "name": "LABZ"}, {"id": second, "name": "CORPX-AZ"},
                               {"id": empty, "name": "Unconfigured"}],
              "rules": [{"subdivision": target, "kind": rule, "value": val}
                        for target, rule, val in [(first, "exception", "synthetic-labz"),
                        (second, "hostname", "synthetic-*"), (first, "hostname", "ambiguous"),
                        (second, "hostname", "ambiguous")]]}
    path = f"/api/vm/subdivisions/{estate}"
    preview = client.post(path + "/preview", json=config, headers=owner)
    assert preview.status_code == 200, preview.text
    assert preview.json()["counts"] == {first: 1, second: 1, "ambiguous": 1, "unmatched": 1}
    assert client.put(path, json=config, headers=foreign).status_code == 404
    assert client.put(path, json=config, headers=engineer).status_code == 403
    assert client.get(path, headers=owner).json()["subdivisions"] == []
    assert client.put(path, json=config, headers=owner).status_code == 200

    params = {"subdivision": f"{estate}:{first}", "estates": "CORP", "period": "all"}
    for headers in (owner, owner | {"X-VM-Rules": "raw"}):
        search = client.post("/api/vm/search", params=params, json={"estates": "CORP"}, headers=headers)
        assert [r["plugin_id"] for r in search.json()["items"]] == ["100001"]
        assert client.get("/api/vm/summary", params=params, headers=headers).json()["overall"]["open"] == 1
        assert client.get("/api/vm/worklist", params=params, headers=headers).json()["total"] == 1
        assert [w["open"] for w in client.get("/api/vm/trend", params=params, headers=headers).json()["weeks"]] == [1, 1]
    assert client.get("/api/vm/summary", params=params, headers=foreign).status_code == 404
    grant = f"/api/vm/access/{org['users']['eng'].id}"
    assert client.put(grant, json={"grants": [{"estate_id": org["estates"]["RND"], "access": "read"}]},
                      headers=owner).status_code == 200
    assert client.get("/api/vm/summary", params=params, headers=engineer).status_code == 404
    assert client.get("/api/vm/summary", params=params | {"subdivision": f"{estate}:{empty}"}, headers=owner).status_code == 409
    assert client.get("/api/vm/summary?estates=CORP&lite=true", headers=owner).json()["overall"]["open"] == 4
    response = client.post("/api/vm/exports/vulnerabilities", params=params, headers=owner, json={"estates": "CORP"})
    assert response.status_code == 200
    wb = load_workbook(BytesIO(response.content))
    text = str(list(wb.active.values))
    assert "100001" in text and "100002" not in text
    deck = client.get("/api/vm/exports/deck", params=params | {"kind": "quick"}, headers=owner)
    assert deck.status_code == 200
    with ZipFile(BytesIO(deck.content)) as file:
        slides = b"".join(file.read(p) for p in file.namelist() if p.startswith("ppt/slides/slide") and p.endswith(".xml"))
        assert b"LABZ" in slides


def test_classification_fallback_order_and_scoped_inventory(client, db, org):
    from app.models.vm import ClientEstate, InventoryItem, InventorySource, VmAsset
    from app.services.vm import subdivisions
    from app.services.vm.scope import build_ctx

    estate = db.get(ClientEstate, org["estates"]["CORP"])
    tenant_id = estate.tenant_id
    source = InventorySource(tenant_id=tenant_id, estate_id=estate.id, kind="azure",
                             label="Synthetic inventory", file_name="synthetic.csv")
    other = InventorySource(tenant_id=tenant_id, estate_id=org["estates"]["RND"], kind="azure",
                            label="Other estate", file_name="other.csv")
    db.add_all([source, other])
    db.flush()
    entries = [InventoryItem(tenant_id=tenant_id, source_id=parent.id, item_type="server",
                             name="testbox", ip="192.0.2.10") for parent in (source, other)]
    db.add_all(entries)
    db.commit()
    ctx = build_ctx(db, org["users"]["admin"], tenant_id)
    assert set(subdivisions.inventory(ctx, estate, {e.id for e in entries})) == {entries[0].id}
    path = f"/api/vm/subdivisions/{estate.id}/inventory?q=test"
    assert [entry["id"] for entry in client.get(path, headers=org["h"]["admin"]).json()["items"]] == [entries[0].id]
    assert client.get(path, headers=org["h"]["other"]).status_code == 404
    assert client.get(path, headers=org["h"]["eng"]).status_code == 403
    asset = VmAsset(id=str(uuid4()), name="testbox", short_key="testbox", fqdn="testbox.example.test", ipv4="192.0.2.10")
    targets = [{"id": str(uuid4()), "name": f"Test {i}"} for i in range(5)]
    rules = [{"subdivision": target["id"], "kind": kind, "value": value}
             for target, (kind, value) in zip(targets, [
                 ("asset", asset.id), ("inventory", entries[0].id), ("cidr", "192.0.2.0/24"),
                 ("dns", "example.test"), ("hostname", "test*"),
             ])]
    for index, target in enumerate(targets):
        config = subdivisions.Configuration.model_validate({"subdivisions": targets, "rules": rules[index:]})
        assert tuple(map(str, subdivisions.classifier(ctx, estate, config)(asset))) == ("matched", target["id"])
