"""P0 batch 3b: authentication state machine (decision 9).

MFA enrolment (S10), MFA replacement (S11), JWT revocation (S12), secret
storage (S13), IP-header spoofing (S17), enabled-but-not-required MFA (S22)
and forced password change, tested together.
"""
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
import pytest

from app.models.user import User, UserRole
from tests.factories import (TEST_PASSWORD, auth_headers, login, make_tenant, make_user)

PROTECTED = "/api/vulnerabilities"


@pytest.fixture
def tenant(db):
    return make_tenant(db, "alpha")


def _ok(client, token, path=PROTECTED):
    return client.get(path, headers=auth_headers(token)).status_code


def _enrol(client, token):
    """Run setup + verify with the returned secret; return (secret, new_token)."""
    r = client.post("/api/auth/totp/setup", headers=auth_headers(token),
                    json={"current_password": TEST_PASSWORD})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post("/api/auth/totp/verify-setup", headers=auth_headers(token),
                    json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    return secret, r.json()["access_token"]


def _reload(db, user):
    db.expire_all()
    return db.get(User, user.id)


# ── baseline ───────────────────────────────────────────────────────────────
def test_plain_login_gives_full_session(client, db, tenant):
    u = make_user(db, tenant, UserRole.TENANT_ADMIN)
    r = login(client, u.email)
    assert r.status_code == 200 and r.json()["session_restrictions"] == []
    claims = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
    assert claims["scope"] == "full" and claims["tv"] == 0 and claims["jti"]
    assert _ok(client, r.json()["access_token"]) == 200


# ── forced password change ────────────────────────────────────────────────
def test_forced_password_change_is_restricted_then_upgraded(client, db, tenant):
    u = make_user(db, tenant, UserRole.TENANT_ADMIN, must_change_password=True)
    r = login(client, u.email)
    tok = r.json()["access_token"]
    assert r.json()["session_restrictions"] == ["password_change"]
    assert _ok(client, tok) == 403
    assert client.get("/api/auth/me", headers=auth_headers(tok)).status_code == 200
    r = client.post("/api/users/me/change-password", headers=auth_headers(tok),
                    json={"current_password": TEST_PASSWORD, "new_password": "A-New-Synthetic-Pass-2"})
    assert r.status_code == 200 and r.json()["session_restrictions"] == []
    assert _ok(client, r.json()["access_token"]) == 200
    assert _ok(client, tok) == 401                       # old token revoked


# ── S10 MFA enrolment bypass ──────────────────────────────────────────────
def test_mfa_enrolment_required_gives_restricted_session(client, db, tenant):
    u = make_user(db, tenant, UserRole.TENANT_ADMIN, totp_required=True)
    r = login(client, u.email)
    tok = r.json()["access_token"]
    assert r.json()["session_restrictions"] == ["mfa_enrolment"]
    for path in (PROTECTED, "/api/tracker", "/api/users", "/api/vm/summary", "/api/dashboard/summary"):
        assert client.get(path, headers=auth_headers(tok)).status_code == 403, path
    secret, full = _enrol(client, tok)
    assert _ok(client, full) == 200
    assert _ok(client, tok) == 401
    # From now on the code is required at login.
    assert login(client, u.email).json() == {"status": "totp_required"}
    assert login(client, u.email, totp_code=pyotp.TOTP(secret).now()).status_code == 200


def test_restriction_applies_live_when_admin_requires_mfa(client, db, tenant):
    u = make_user(db, tenant, UserRole.TENANT_USER)
    tok = login(client, u.email).json()["access_token"]
    assert _ok(client, tok) == 200
    u = _reload(db, u)
    u.totp_required = True
    db.commit()
    assert _ok(client, tok) == 403
    assert client.post("/api/auth/totp/setup", headers=auth_headers(tok)).status_code == 200


def test_both_restrictions_password_first_then_mfa(client, db, tenant):
    u = make_user(db, tenant, UserRole.TENANT_USER, must_change_password=True, totp_required=True)
    tok = login(client, u.email).json()["access_token"]
    r = client.post("/api/users/me/change-password", headers=auth_headers(tok),
                    json={"current_password": TEST_PASSWORD, "new_password": "A-New-Synthetic-Pass-2"})
    tok2 = r.json()["access_token"]
    assert r.json()["session_restrictions"] == ["mfa_enrolment"]
    assert _ok(client, tok2) == 403
    _, full = _enrol(client, tok2)
    assert _ok(client, full) == 200


# ── S22 enabled-but-not-required MFA must be enforced ─────────────────────
def test_enabled_mfa_enforced_even_when_not_required(client, db, tenant):
    u = make_user(db, tenant, UserRole.TENANT_USER)
    tok = login(client, u.email).json()["access_token"]
    secret, _ = _enrol(client, tok)
    u = _reload(db, u)
    assert u.totp_enabled and not u.totp_required
    assert login(client, u.email).json() == {"status": "totp_required"}
    assert login(client, u.email, totp_code="000000").status_code == 401
    assert login(client, u.email, totp_code=pyotp.TOTP(secret).now()).status_code == 200


# ── S11 MFA replacement without reauthentication ──────────────────────────
@pytest.fixture
def mfa_user(client, db, tenant):
    u = make_user(db, tenant, UserRole.TENANT_ADMIN)
    secret, _ = _enrol(client, login(client, u.email).json()["access_token"])
    tok = login(client, u.email, totp_code=pyotp.TOTP(secret).now()).json()["access_token"]
    return u, secret, tok


def test_replacement_requires_password_and_current_code(client, db, mfa_user):
    u, secret, tok = mfa_user
    h = auth_headers(tok)
    assert client.post("/api/auth/totp/setup", headers=h).status_code == 403
    assert client.post("/api/auth/totp/setup", headers=h,
                       json={"current_password": "wrong", "totp_code": pyotp.TOTP(secret).now()}).status_code == 403
    assert client.post("/api/auth/totp/setup", headers=h,
                       json={"current_password": TEST_PASSWORD, "totp_code": "000000"}).status_code == 403
    u = _reload(db, u)
    assert u.totp_enabled and u.totp_pending_secret_enc is None


def test_pending_secret_does_not_disable_active_mfa(client, db, mfa_user):
    u, secret, tok = mfa_user
    r = client.post("/api/auth/totp/setup", headers=auth_headers(tok),
                    json={"current_password": TEST_PASSWORD, "totp_code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200
    u = _reload(db, u)
    assert u.totp_enabled is True
    # Old authenticator still required and still works until the new one is verified.
    assert login(client, u.email).json() == {"status": "totp_required"}
    assert login(client, u.email, totp_code=pyotp.TOTP(secret).now()).status_code == 200


def test_replacement_activates_new_secret_and_revokes_sessions(client, db, mfa_user):
    u, old_secret, tok = mfa_user
    other_session = login(client, u.email, totp_code=pyotp.TOTP(old_secret).now()).json()["access_token"]
    r = client.post("/api/auth/totp/setup", headers=auth_headers(tok),
                    json={"current_password": TEST_PASSWORD, "totp_code": pyotp.TOTP(old_secret).now()})
    new_secret = r.json()["secret"]
    r = client.post("/api/auth/totp/verify-setup", headers=auth_headers(tok),
                    json={"code": pyotp.TOTP(new_secret).now()})
    assert r.status_code == 200
    assert _ok(client, r.json()["access_token"]) == 200
    assert _ok(client, other_session) == 401
    assert _ok(client, tok) == 401
    assert login(client, u.email, totp_code=pyotp.TOTP(new_secret).now()).status_code == 200


# ── S12 JWT revocation ────────────────────────────────────────────────────
def test_logout_revokes_token(client, db, tenant):
    u = make_user(db, tenant)
    tok = login(client, u.email).json()["access_token"]
    assert client.post("/api/auth/logout", headers=auth_headers(tok)).status_code == 200
    assert _ok(client, tok) == 401


@pytest.mark.parametrize("event", ["reset_password", "role_change", "deactivate", "totp_disable"])
def test_admin_events_revoke_target_sessions(client, db, tenant, event):
    target = make_user(db, tenant, UserRole.TENANT_USER)
    admin = make_user(db, tenant, UserRole.SUPERADMIN)
    ttok = login(client, target.email).json()["access_token"]
    ah = auth_headers(login(client, admin.email).json()["access_token"])
    if event == "reset_password":
        r = client.post(f"/api/users/{target.id}/reset-password", headers=ah)
    elif event == "role_change":
        r = client.patch(f"/api/users/{target.id}", headers=ah, json={"role": "tenant_admin"})
    elif event == "deactivate":
        r = client.patch(f"/api/users/{target.id}", headers=ah, json={"is_active": False})
    else:
        r = client.post(f"/api/auth/totp/disable/{target.id}", headers=ah)
    assert r.status_code == 200, r.text
    assert _ok(client, ttok) == 401


def test_legacy_token_without_version_rejected(client, db, tenant):
    from app.config import get_settings

    u = make_user(db, tenant)
    now = datetime.now(timezone.utc)
    legacy = jwt.encode({"sub": u.id, "email": u.email, "role": "tenant_user", "tenant_id": tenant.id,
                         "iat": now, "exp": now + timedelta(hours=1)},
                        get_settings().JWT_SECRET, algorithm="HS256")
    assert _ok(client, legacy) == 401


# ── S13 secret storage ────────────────────────────────────────────────────
def test_totp_secret_encrypted_at_rest(client, db, mfa_user):
    u, secret, _ = mfa_user
    u = _reload(db, u)
    assert u.totp_secret is None and u.totp_secret_enc and secret not in u.totp_secret_enc


def test_legacy_plaintext_secret_still_works_and_script_migrates_it(client, db, tenant):
    u = make_user(db, tenant)
    secret = pyotp.random_base32()
    u.totp_secret, u.totp_enabled = secret, True
    db.commit()
    assert login(client, u.email, totp_code=pyotp.TOTP(secret).now()).status_code == 200
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location(
        "enc", Path(__file__).resolve().parents[2] / "scripts" / "p0_encrypt_totp_secrets.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(apply=False) == 0
    assert _reload(db, u).totp_secret == secret          # dry run writes nothing
    assert mod.main(apply=True) == 0
    u = _reload(db, u)
    assert u.totp_secret is None and u.totp_secret_enc
    assert login(client, u.email, totp_code=pyotp.TOTP(secret).now()).status_code == 200
    # Rollback aid: --revert restores plaintext so pre-3b code can still log in.
    assert mod.revert(apply=True) == 0
    assert _reload(db, u).totp_secret == secret


def test_remember_device_token_hashed_and_bound(client, db, mfa_user):
    u, secret, tok = mfa_user
    r = login(client, u.email, totp_code=pyotp.TOTP(secret).now(), remember_device=True)
    remember = r.json()["remember_device_token"]
    u = _reload(db, u)
    assert u.remember_device_token is None and u.remember_device_token_hash
    assert remember not in (u.remember_device_token_hash or "")
    assert login(client, u.email, remember_device_token=remember).status_code == 200
    assert login(client, u.email, remember_device_token=remember + "x").json() == {"status": "totp_required"}
    u.remember_device_until = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()
    assert login(client, u.email, remember_device_token=remember).json() == {"status": "totp_required"}


def test_migration_hash_matches_application_hash():
    """d4e8b2c6f301 converts stored tokens with Postgres sha256(); must match Python."""
    from sqlalchemy import text

    from app.database import engine
    from app.services.security.remember_device import _hash

    with engine.connect() as c:
        pg = c.execute(text("select encode(sha256(convert_to(:t, 'UTF8')), 'hex')"),
                       {"t": "synthetic-token-Ω"}).scalar()
    assert pg == _hash("synthetic-token-Ω")


# ── S17 IP header spoofing ────────────────────────────────────────────────
def test_x_forwarded_for_cannot_bypass_ip_allowlist(client, db, tenant):
    u = make_user(db, tenant, allowed_ips="192.0.2.10")
    spoof = {"X-Real-IP": "198.51.100.7", "X-Forwarded-For": "192.0.2.10"}
    r = client.post("/api/auth/login", json={"email": u.email, "password": TEST_PASSWORD}, headers=spoof)
    assert "access_token" not in r.json()          # honeypot response, no token
    tok = login(client, u.email).json()["access_token"]
    assert client.get(PROTECTED, headers={"Authorization": f"Bearer {tok}", **spoof}).status_code == 403


def test_x_real_ip_ignored_from_untrusted_peer():
    from starlette.requests import Request

    from app.services.security.client_ip import client_ip

    def req(peer, headers):
        return Request({"type": "http", "client": (peer, 1), "headers":
                        [(k.lower().encode(), v.encode()) for k, v in headers.items()]})

    assert client_ip(req("203.0.113.5", {"X-Real-IP": "192.0.2.10"})) == "203.0.113.5"
    assert client_ip(req("127.0.0.1", {"X-Real-IP": "192.0.2.10",
                                       "X-Forwarded-For": "10.0.0.1"})) == "192.0.2.10"


# ── P0 final review additions ─────────────────────────────────────────────
def test_voluntary_mfa_setup_requires_password(client, db, tenant):
    u = make_user(db, tenant)
    tok = login(client, u.email).json()["access_token"]
    assert client.post("/api/auth/totp/setup", headers=auth_headers(tok)).status_code == 403
    assert client.post("/api/auth/totp/setup", headers=auth_headers(tok),
                       json={"current_password": "wrong"}).status_code == 403
    assert client.post("/api/auth/totp/setup", headers=auth_headers(tok),
                       json={"current_password": TEST_PASSWORD}).status_code == 200


def test_forced_enrolment_needs_no_password(client, db, tenant):
    u = make_user(db, tenant, totp_required=True)
    tok = login(client, u.email).json()["access_token"]
    assert client.post("/api/auth/totp/setup", headers=auth_headers(tok)).status_code == 200


def test_wrong_totp_codes_lock_the_account(client, db, mfa_user):
    u, secret, _ = mfa_user
    assert login(client, u.email, totp_code="000000").status_code == 401
    assert login(client, u.email, totp_code="000001").status_code == 401
    assert login(client, u.email, totp_code="000002").status_code == 403
    u = _reload(db, u)
    assert u.locked_until is not None
    # Locked: even the right code gets the honeypot response, no token.
    assert "access_token" not in login(client, u.email, totp_code=pyotp.TOTP(secret).now()).json()


def test_successful_totp_resets_failure_counter(client, db, mfa_user):
    u, secret, _ = mfa_user
    assert login(client, u.email, totp_code="000000").status_code == 401
    assert login(client, u.email, totp_code=pyotp.TOTP(secret).now()).status_code == 200
    assert _reload(db, u).failed_login_count == 0


def test_undecryptable_secret_fails_closed_not_500(client, db, mfa_user):
    u, secret, _ = mfa_user
    u = _reload(db, u)
    from base64 import b64encode

    u.totp_secret_enc = b64encode(b"not-valid-ciphertext").decode("ascii")
    db.commit()
    r = login(client, u.email, totp_code=pyotp.TOTP(secret).now())
    assert r.status_code == 401
