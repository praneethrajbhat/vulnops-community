import pytest
from sqlalchemy import select

from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.models.vm import ClientEstate, VmAsset, VmConnection, VmFinding, VmUpload
from app.services.auth_service import verify_password
from scripts.bootstrap_platform import bootstrap
from tests.factories import TEST_IP, auth_headers, login


def test_bootstrap_and_onboard_empty_platform(db, client):
    password = "Synthetic-bootstrap-pass-1"
    admin_id = bootstrap(db, "platform@synthetic.example", password, TEST_IP)
    admin = db.get(User, admin_id)
    assert admin.role == UserRole.SUPERADMIN and admin.tenant_id is None
    assert admin.totp_required and verify_password(password, admin.hashed_password)
    for model in (Tenant, ClientEstate, VmAsset, VmConnection, VmFinding, VmUpload):
        assert db.scalar(select(model.id).limit(1)) is None
    with pytest.raises(ValueError, match="empty database"):
        bootstrap(db, "second@synthetic.example", password, TEST_IP)
    db.rollback()

    # The first login normally has to enrol MFA. This fixture represents the
    # platform actor after that flow, as covered by the browser suite.
    admin.totp_required = False
    db.commit()
    headers = auth_headers(login(client, admin.email, password).json()["access_token"])
    initial = "Synthetic-organisation-pass-1"
    request = {"name": "Generic customer", "slug": "generic-customer",
               "admin_email": "customer@synthetic.example", "initial_password": initial, "admin_network": TEST_IP}
    result = client.post("/api/platform/organisations", json=request, headers=headers)
    assert result.status_code == 201, result.text
    assert initial not in result.text
    tenant = db.get(Tenant, result.json()["id"])
    customer = db.scalar(select(User).where(User.tenant_id == tenant.id))
    assert tenant.features == {"vm": True} and not customer.vm_all_estates
    assert customer.totp_required and customer.must_change_password
    invalid = client.post("/api/platform/organisations", json=request | {"admin_email": "invalid"}, headers=headers)
    assert invalid.status_code == 422 and initial not in invalid.text
