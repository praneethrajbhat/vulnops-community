"""Seed repeatability and scoped synthetic restoration on a migrated database."""
from datetime import date
from secrets import token_hex

import pytest
from sqlalchemy import func, select

from app.config import get_settings
from app.models.user import UserRole
from app.models.vm import VmAsset, VmFinding, VmTrendPoint
from app.services.vm import demo_data
from tests.factories import make_tenant, make_user


def test_seed_restore_and_standard_mode_gate(client, db, monkeypatch):
    settings = get_settings()
    admin = make_user(db, None, UserRole.SUPERADMIN, email="operator@synthetic.example")
    admin_id = admin.id
    passwords = [token_hex(16) for _ in demo_data.ORGS]
    ending = date(2026, 11, 20)
    profile = demo_data.Profile()

    with pytest.raises(ValueError, match="APP_MODE=demo"):
        demo_data.import_demo(db, ending, profile, passwords)
    monkeypatch.setattr(settings, "APP_MODE", "demo")
    assert demo_data.import_demo(db, ending, profile, passwords)
    assert not demo_data.import_demo(db, ending, profile, passwords)
    demo_data.rebuild(db)
    initial = db.scalar(select(func.count()).select_from(VmFinding))
    assert initial > 0
    assert db.scalar(select(func.count()).select_from(VmTrendPoint)) > 0
    assert all(asset.fqdn.endswith(".example") for asset in db.scalars(select(VmAsset)))
    login = client.post("/api/auth/login", json={
        "email": "viewer1@vulnops-demo.example.com", "password": passwords[0],
    })
    assert login.status_code == 200 and "access_token" in login.json()

    foreign = make_tenant(db, "unrelated-fictional-org")
    with pytest.raises(ValueError, match="dedicated synthetic demo"):
        demo_data.import_demo(db, ending, profile, passwords, restore=True)
    db.rollback()
    db.delete(foreign)
    db.commit()

    assert demo_data.import_demo(db, ending, profile, passwords, restore=True)
    assert db.scalar(select(func.count()).select_from(VmFinding)) == initial
    assert db.get(type(admin), admin_id).tenant_id is None
