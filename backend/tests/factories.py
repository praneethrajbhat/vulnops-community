"""Synthetic test data. No real names, hosts, IPs (RFC 5737 only) or client data."""
import uuid

from app.models.tenant import Tenant
from app.models.upload import ScanUpload, UploadStatus
from app.models.user import User, UserRole
from app.models.vulnerability import SeverityLevel, VulnerabilityFinding
from app.services.auth_service import hash_password

TEST_IP = "192.0.2.10"           # RFC 5737 TEST-NET-1
TEST_PASSWORD = "Synthetic-Test-Password-1"


def make_tenant(db, slug: str) -> Tenant:
    t = Tenant(name=f"Tenant {slug}", slug=slug, is_active=True)
    db.add(t)
    db.commit()
    db.refresh(t)
    return t


def make_user(db, tenant, role: UserRole = UserRole.TENANT_USER, *, email=None,
              password=TEST_PASSWORD, allowed_ips=TEST_IP, **extra) -> User:
    u = User(
        email=email or f"{role.value}.{uuid.uuid4().hex[:8]}@users.example.com",
        hashed_password=hash_password(password),
        full_name=extra.pop("full_name", f"Synthetic {role.value}"),
        role=role,
        tenant_id=tenant.id if tenant else None,
        allowed_ips=allowed_ips,
        **extra,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def make_upload(db, tenant, user=None) -> ScanUpload:
    up = ScanUpload(tenant_id=tenant.id, original_filename="synthetic.csv",
                    status=UploadStatus.COMPLETED, uploaded_by=user.id if user else None)
    db.add(up)
    db.commit()
    db.refresh(up)
    return up


def make_finding(db, tenant, upload, plugin_id="100001", severity=SeverityLevel.HIGH,
                 **extra) -> VulnerabilityFinding:
    f = VulnerabilityFinding(
        tenant_id=tenant.id, scan_upload_id=upload.id, plugin_id=plugin_id,
        plugin_name=f"Synthetic plugin {plugin_id}", severity=severity, **extra,
    )
    db.add(f)
    db.commit()
    db.refresh(f)
    return f


def login(client, email, password=TEST_PASSWORD, ip=TEST_IP, **body):
    """Log in through the real endpoint. X-Real-IP is what Nginx sets."""
    return client.post("/api/auth/login", json={"email": email, "password": password, **body},
                       headers={"X-Real-IP": ip})


def auth_headers(token, ip=TEST_IP):
    return {"Authorization": f"Bearer {token}", "X-Real-IP": ip}


def make_script(db, tenant, finding, script_type="detection", status="completed"):
    from app.models.script import GeneratedScript, ScriptStatus, ScriptType

    s = GeneratedScript(tenant_id=tenant.id, vulnerability_id=finding.id,
                        script_type=ScriptType(script_type), status=ScriptStatus(status),
                        content="Write-Output 'synthetic'")
    db.add(s)
    db.commit()
    db.refresh(s)
    return s


def make_feedback(db, script, text="synthetic Intune error", user=None):
    from app.models.script_feedback import ScriptFeedback

    corp = ScriptFeedback(script_id=script.id, finding_id=script.vulnerability_id,
                        feedback_text=text, submitted_by=user.id if user else None,
                        generation_attempt=1)
    db.add(corp)
    db.commit()
    db.refresh(corp)
    return corp


def make_label(db, tenant, name="APPS"):
    from app.models.vuln_tracker import TrackerTenant

    t = TrackerTenant(tenant_id=tenant.id, name=name)
    db.add(t)
    db.commit()
    db.refresh(t)
    return t


def make_tracker_entry(db, tenant, *, assignee=None, label=None, plugin_id="100001", status="Open"):
    from app.models.vuln_tracker import TrackerEntry

    e = TrackerEntry(tenant_id=tenant.id, plugin_id=plugin_id, plugin_name=f"Synthetic {plugin_id}",
                     status=status, risk_register=False,
                     assigned_to=(assignee.full_name if assignee else None),
                     assigned_user_id=(assignee.id if assignee else None),
                     tracker_tenant_id=(label.id if label else None))
    db.add(e)
    db.commit()
    db.refresh(e)
    return e


def token_for(client, user):
    r = login(client, user.email)
    assert r.status_code == 200 and "access_token" in r.json(), r.text
    return r.json()["access_token"]
