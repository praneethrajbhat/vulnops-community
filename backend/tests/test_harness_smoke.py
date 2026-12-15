"""Harness smoke tests: prove the harness works against current behaviour.

These do not test security fixes; they establish a baseline on the code as it
is (commit 20a7916 + production snapshot).
"""
from app.models.user import UserRole
from tests.factories import (auth_headers, login, make_finding, make_tenant, make_upload,
                             make_user)


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_database_is_test_db(db):
    from sqlalchemy import text

    assert db.execute(text("select current_database()")).scalar() == "vulnops_test"


def test_login_and_me(client, db):
    tenant = make_tenant(db, "alpha")
    user = make_user(db, tenant, UserRole.TENANT_ADMIN)
    r = login(client, user.email)
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    me = client.get("/api/auth/me", headers=auth_headers(token))
    assert me.status_code == 200
    assert me.json()["email"] == user.email


def test_unauthenticated_request_rejected(client):
    r = client.get("/api/vulnerabilities")
    assert r.status_code in (401, 403)


def test_vulnerability_list_is_tenant_scoped(client, db):
    alpha, beta = make_tenant(db, "alpha"), make_tenant(db, "beta")
    ua = make_user(db, alpha, UserRole.TENANT_ADMIN)
    ub = make_user(db, beta, UserRole.TENANT_ADMIN)
    make_finding(db, alpha, make_upload(db, alpha), plugin_id="100001")

    ta = login(client, ua.email).json()["access_token"]
    tb = login(client, ub.email).json()["access_token"]
    ra = client.get("/api/vulnerabilities", headers=auth_headers(ta))
    rb = client.get("/api/vulnerabilities", headers=auth_headers(tb))
    assert ra.status_code == 200 and rb.status_code == 200
    assert ra.json()["total"] == 1
    assert rb.json()["total"] == 0


def test_celery_runs_eagerly_without_broker():
    from app.celery_app import celery

    assert celery.conf.task_always_eager is True
