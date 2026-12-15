from datetime import datetime, timezone

from app.models.user import UserRole
from tests.factories import auth_headers, make_tenant, make_user, token_for


def test_platform_context_is_explicit_and_scoped(client, db, org):
    platform = make_user(db, None, UserRole.SUPERADMIN)
    headers = auth_headers(token_for(client, platform))
    assert client.get("/api/vm/me", headers=headers).status_code == 403
    first, second = org["tenant"], org["other"]
    second.features = {"vm": True}
    archived = make_tenant(db, "archived-context")
    archived.features = {"vm": True}
    archived.archived_at = datetime.now(timezone.utc)
    db.commit()

    options = client.get("/api/vm/organisations", headers=headers)
    assert "no-store" in options.headers["Cache-Control"].split(", ")
    assert {choice["id"] for choice in options.json()["organisations"]} == {first.id, second.id}
    assert client.get("/api/vm/organisations", headers=org["h"]["eng"]).status_code == 403

    def scoped(tenant):
        return headers | {"X-VM-Organisation": tenant.id}

    for tenant in [first, second, first]:
        response = client.get("/api/vm/me", headers=scoped(tenant))
        assert "no-store" in response.headers["Cache-Control"].split(", ")
        me = response.json()
        assert me["tenant"]["id"] == tenant.id
        access = client.get("/api/vm/access", headers=scoped(tenant)).json()
        assert {user["id"] for user in access}.isdisjoint({org["users"]["eng"].id}) == (tenant.id == second.id)
        if tenant.id == second.id:
            assert org["estates"]["CORP"] not in {estate["id"] for estate in me["estates"]}
    assert client.get("/api/vm/me", headers=scoped(archived)).status_code == 404
    assert client.get("/api/vm/me", headers=headers | {"X-VM-Organisation": "invalid"}).status_code == 404
    other_context = org["h"]["eng"] | {"X-VM-Organisation": second.id}
    assert client.get("/api/vm/me", headers=other_context).status_code == 403
    assert client.get("/api/vm/me", headers=org["h"]["eng"]).json()["tenant"]["id"] == first.id
