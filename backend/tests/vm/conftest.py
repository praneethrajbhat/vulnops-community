import importlib.util
from pathlib import Path

import pytest

from app.models.tenant import Tenant
from app.models.user import UserRole
from tests.factories import auth_headers, make_tenant, make_user, token_for
from tests.vm.tenable_fixtures import csv_bytes

BACKEND = Path(__file__).resolve().parents[2]


ESTATE_PLAN = Path(__file__).with_name("synthetic_estate_plan.json")


def _seed_module():
    spec = importlib.util.spec_from_file_location("seed", BACKEND / "scripts" / "vm_seed_estates.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def org(db, client):
    """Aster Kite (VM enabled, 5 estates) + a second organisation with its own estate."""
    sph = make_tenant(db, "aster kite")
    assert _seed_module().main(sph.id, apply=True, plan_path=ESTATE_PLAN) == 0
    other = make_tenant(db, "otherorg")
    other.features = {"vm": True}
    db.commit()
    from app.models.vm import ClientEstate
    db.add(ClientEstate(tenant_id=other.id, code="ZZ", name="Other estate", sort_order=0, filename_hints=["zz"]))
    db.commit()
    users = {
        "admin": make_user(db, sph, UserRole.TENANT_ADMIN, full_name="Ada Admin"),
        "eng": make_user(db, sph, UserRole.TENANT_USER, full_name="Eve Engineer", permissions=["tracker.read_all"]),
        "other": make_user(db, other, UserRole.TENANT_ADMIN),
    }
    db.expire_all()
    estates = {e.code: e.id for e in db.query(ClientEstate).filter(ClientEstate.tenant_id == sph.id)}
    hdr = {k: auth_headers(token_for(client, u)) for k, u in users.items()}
    return {"tenant": sph, "other": other, "users": users, "h": hdr, "estates": estates}


def upload(client, h, week, files, kind="weekly", adjust=None, commit=True):
    """POST a batch (parsed eagerly in tests), optionally adjust items, commit."""
    r = client.post("/api/vm/uploads/batches", headers=h, data={"week_ending": week, "kind": kind},
                    files=[("files", (name, data, "text/csv")) for name, data in files])
    assert r.status_code == 202, r.text
    bid = r.json()["id"]
    b = client.get(f"/api/vm/uploads/batches/{bid}", headers=h).json()
    assert b["status"] == "preview", b
    for idx, patch in (adjust or {}).items():
        b = client.patch(f"/api/vm/uploads/batches/{bid}/items/{idx}", headers=h, json=patch).json()
    if not commit:
        return b
    c = client.post(f"/api/vm/uploads/batches/{bid}/commit", headers=h)
    return b, c


def weekly(client, h, week, name, rows, **kw):
    b, c = upload(client, h, week, [(name, csv_bytes(rows))], **kw)
    assert c.status_code == 202 and c.json().get("status") == "saved", (c.text, b)
    return b, c.json()
