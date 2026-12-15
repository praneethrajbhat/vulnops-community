from app.config import get_settings
from app.models.user import UserRole
from app.models.vm import UserEstateAccess
from app.services.authz import DEMO_READ_ONLY
from tests.factories import auth_headers, login, make_user


def test_external_account_is_read_only_and_logout_revokes(client, db, org, monkeypatch):
    monkeypatch.setattr(get_settings(), "APP_MODE", "demo")
    viewer = org["users"]["eng"]
    viewer.allowed_ips = "0.0.0.0/0,::/0"
    viewer.vm_all_estates = False
    viewer.permissions = [DEMO_READ_ONLY]
    org["tenant"].features = dict(org["tenant"].features) | {"demo_data": True}
    db.add(UserEstateAccess(tenant_id=viewer.tenant_id, user_id=viewer.id,
                            estate_id=org["estates"]["CORP"], access="read"))
    db.commit()
    ip = "198.51.100.21"
    token = login(client, viewer.email, ip=ip).json()["access_token"]
    headers = auth_headers(token, ip=ip)
    data = client.get("/api/vm/me", headers=headers).json()
    assert [e["code"] for e in data["estates"]] == ["CORP"] and not data["estates"][0]["writable"]
    assert client.post("/api/vm/search", headers=headers, json={}).status_code == 200
    for method, path in (
        ("GET", "/api/platform/organisations"),
        ("GET", "/api/vm/connections"),
        ("POST", "/api/vm/ideas"),
        ("POST", "/api/vm/tracker/bulk"),
        ("PUT", "/api/vm/settings"),
    ):
        assert client.request(method, path, headers=headers, json={}).status_code == 403
    assert client.get("/api/vm/me").status_code in (401, 403)
    assert login(client, org["users"]["admin"].email, ip=ip).json().get("access_token") is None
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/vm/me", headers=headers).status_code == 401


def test_demo_permission_cannot_enable_other_org_or_elevated_account(client, db, org, monkeypatch):
    outsider = make_user(db, org["other"], UserRole.TENANT_USER, permissions=[DEMO_READ_ONLY])
    outsider.vm_all_estates = False
    db.commit()
    token = login(client, outsider.email).json()["access_token"]
    assert client.get("/api/vm/me", headers=auth_headers(token)).status_code == 403
