"""Link an existing unlinked entry without broadening approval or device scope."""
from app.models.vm import ChangeLog, Risk, RiskLink
from tests.vm.conftest import weekly
from tests.vm.test_vm_api import W2, base_rows


def test_attach_existing_risk_is_scoped_and_idempotent(client, db, org):
    admin, reader, foreign = (org["h"][role] for role in ("admin", "eng", "other"))
    corp = org["estates"]["CORP"]
    weekly(client, admin, W2, "corp.csv", base_rows())
    orphan = RiskLink(tenant_id=org["tenant"].id, estate_id=corp, host_type="S", plugin_id="100002",
                      hosts=["srv1"], reason="Existing decision")
    risk = Risk(tenant_id=org["tenant"].id, risk_code="R-1", fields={"risk_id": "R-1", "response": "Risk Accepted by Client (Retain)"})
    other = Risk(tenant_id=org["other"].id, risk_code="R-1", fields={"risk_id": "R-1", "response": "Risk Accepted by Client (Retain)"})
    db.add_all([orphan, risk, other])
    db.commit()
    eng = org["users"]["eng"]
    grant = f"/api/vm/access/{eng.id}"
    assert client.put(grant, headers=admin, json={"grants": [{"estate_id": corp, "access": "read"}]}).status_code == 200
    path = f"/api/vm/risk-links/{orphan.id}/risk"
    payload = {"risk_id": risk.id}
    assert client.get("/api/vm/risks", headers=foreign).json()["unlinked"] == []
    assert client.put(path, json=payload, headers=foreign).status_code == 404
    assert client.put(path, json=payload, headers=reader).status_code == 403
    assert client.put(path, json={"risk_id": other.id}, headers=admin).status_code == 404
    assert client.get("/api/vm/risks", headers=reader).json()["unlinked"][0]["id"] == orphan.id
    for _ in range(2):
        assert client.put(path, json=payload, headers=admin).status_code == 200
    db.refresh(orphan)
    assert orphan.hosts == ["srv1"] and orphan.reason == "Existing decision"
    assert db.query(ChangeLog).filter_by(entity_type="risk_link", entity_id=orphan.id).count() == 1

    search = lambda headers: client.post("/api/vm/search", headers=headers, json={"estates": "CORP"}).json()["items"]
    matches = lambda headers: {r["host"] for r in search(headers) if r["plugin_id"] == "100002"}
    assert matches(admin) == {"SRV2"}
    assert matches(admin | {"X-VM-Rules": "raw"}) == {"SRV1", "SRV2"}
