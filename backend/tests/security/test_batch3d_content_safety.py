"""P0 batch 3d: stored XSS (S07), note attachments (S08), image uploads (S09)."""
import io
import re
import time
from pathlib import Path

import pytest
from PIL import Image

from app.models.user import UserRole
from app.services.security import signed_url
from app.services.security.html_sanitize import notes_plain_text, sanitize_notes_html
from tests.factories import (auth_headers, make_finding, make_tenant, make_upload, make_user,
                             token_for)

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    '<img src="javascript:alert(1)">',
    '<a href="javascript:alert(1)">x</a>',
    "<svg onload=alert(1)><circle/></svg>",
    '<iframe src="https://example.com"></iframe>',
    '<p onclick="alert(1)">hi</p>',
    '<span style="background:url(javascript:alert(1))">x</span>',
    '<span style="color:red;position:fixed">x</span>',
    "<style>body{display:none}</style>",
    '<img src="https://attacker.example/x.png">',
    "<object data=x></object><embed src=x>",
    "<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>",
    '<IMG SRC=JaVaScRiPt:alert(1)>',
    '<div><p>ok</p></div><base href="https://attacker.example/">',
]
DANGEROUS = re.compile(r"<script|onerror|onload|onclick|javascript:|<iframe|<svg|<style|<object|"
                       r"<embed|<base|attacker\.example|position\s*:", re.I)


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_sanitizer_removes_active_content(payload):
    out = sanitize_notes_html(payload, "tenant-a")
    assert not DANGEROUS.search(out), out


def test_sanitizer_keeps_editor_formatting():
    html = ('<p><strong>Deploy</strong> as <em>SYSTEM</em> <u>now</u></p><ul><li>a</li></ul>'
            '<p><span style="color: #dc2626">red</span></p>')
    out = sanitize_notes_html(html, "tenant-a")
    for frag in ("<strong>Deploy</strong>", "<em>SYSTEM</em>", "<u>now</u>", "<li>a</li>",
                 'style="color: #dc2626"'):
        assert frag in out


def test_sanitizer_keeps_only_own_tenant_images():
    own = '<img src="/api/notes/images/tenant-a/' + "a" * 32 + '.png?exp=1&sig=zz">'
    other = '<img src="/api/notes/images/tenant-b/' + "b" * 32 + '.png">'
    out = sanitize_notes_html(own + other, "tenant-a")
    assert 'src="/api/notes/images/tenant-a/' + "a" * 32 + '.png"' in out   # canonical, unsigned
    assert "tenant-b" not in out


def test_plain_text_preview():
    assert notes_plain_text('<p>a <img src=x onerror=alert(1)> &lt;b&gt;</p>') == "a <b>"


@pytest.fixture
def setup(db):
    alpha, beta = make_tenant(db, "alpha"), make_tenant(db, "beta")
    admin = make_user(db, alpha, UserRole.TENANT_ADMIN)
    b_admin = make_user(db, beta, UserRole.TENANT_ADMIN)
    finding = make_finding(db, alpha, make_upload(db, alpha))
    return alpha, beta, admin, b_admin, finding


def test_notes_api_stores_and_returns_sanitized(client, db, setup):
    alpha, _, admin, _, finding = setup
    h = auth_headers(token_for(client, admin))
    r = client.patch(f"/api/vulnerabilities/{finding.id}/notes", headers=h,
                     json={"notes": "<p>ok</p><img src=x onerror=alert(1)><script>x</script>"})
    assert r.status_code == 200
    db.refresh(finding)
    assert not DANGEROUS.search(finding.deployment_notes) and "<p>ok</p>" in finding.deployment_notes
    got = client.get(f"/api/vulnerabilities/{finding.id}/notes", headers=h).json()["notes"]
    assert not DANGEROUS.search(got)


def test_legacy_stored_html_is_sanitized_on_read(client, db, setup):
    _, _, admin, _, finding = setup
    finding.deployment_notes = '<p>x</p><svg onload=alert(1)></svg>'
    db.commit()
    h = auth_headers(token_for(client, admin))
    assert not DANGEROUS.search(client.get(f"/api/vulnerabilities/{finding.id}/notes", headers=h).json()["notes"])
    prev = client.get("/api/vulnerabilities/notes/search", headers=h).json()
    assert prev and "<" not in prev[0]["notes_preview"]


def _png(size=(4, 4), trailer=b""):
    buf = io.BytesIO()
    Image.new("RGB", size, (200, 30, 30)).save(buf, format="PNG")
    return buf.getvalue() + trailer


def _upload(client, h, data, name="a.png", ctype="image/png"):
    return client.post("/api/vulnerabilities/notes/image", headers=h, files={"file": (name, data, ctype)})


def test_image_upload_validates_reencodes_and_signs(client, setup):
    alpha, _, admin, _, _ = setup
    h = auth_headers(token_for(client, admin))
    r = _upload(client, h, _png(trailer=b"<script>alert(1)</script>"), name="evil.html", ctype="text/html")
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    m = re.match(rf"^/api/notes/images/{alpha.id}/([0-9a-f]{{32}}\.png)\?exp=\d+&sig=[0-9a-f]{{64}}$", url)
    assert m, url
    img = client.get(url)
    assert img.status_code == 200
    assert img.headers["content-type"] == "image/png"
    assert img.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in img.headers["content-security-policy"]
    assert b"<script>" not in img.content            # polyglot trailer stripped by re-encode


@pytest.mark.parametrize("data,name,ctype", [
    (b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>', "a.svg", "image/svg+xml"),
    (b"<html><script>alert(1)</script></html>", "a.png", "image/png"),
    (b"", "a.png", "image/png"),
    (b"GIF89a" + b"\x00" * 20, "a.gif", "image/gif"),
])
def test_image_upload_rejects_non_images(client, setup, data, name, ctype):
    _, _, admin, _, _ = setup
    r = _upload(client, auth_headers(token_for(client, admin)), data, name, ctype)
    assert r.status_code == 400


def test_image_upload_requires_admin(client, db, setup):
    alpha = setup[0]
    user = make_user(db, alpha, UserRole.TENANT_USER)
    assert _upload(client, auth_headers(token_for(client, user)), _png()).status_code == 403


def test_image_serving_requires_valid_unexpired_signature(client, setup):
    alpha, beta, admin, _, _ = setup
    url = _upload(client, auth_headers(token_for(client, admin)), _png()).json()["url"]
    path, query = url.split("?")
    fname = path.rsplit("/", 1)[1]
    assert client.get(path).status_code == 404                                  # unsigned
    assert client.get(path + "?exp=9999999999&sig=" + "0" * 64).status_code == 404   # forged
    expired = signed_url.sign(alpha.id, fname, ttl=-10)
    assert client.get(expired).status_code == 404
    assert client.get(f"/api/notes/images/{beta.id}/{fname}?{query}").status_code == 404  # other tenant
    assert client.get(url).status_code == 200


@pytest.mark.parametrize("bad", ["../../etc/passwd", "..%2f..%2fetc%2fpasswd", "x.png",
                                 "a" * 32 + ".svg", "a" * 32 + ".png/../x"])
def test_image_route_rejects_bad_filenames(client, setup, bad):
    alpha = setup[0]
    assert client.get(f"/api/notes/images/{alpha.id}/{bad}?exp=9999999999&sig=x").status_code == 404


def test_static_mount_removed():
    from app.main import app

    assert not any(getattr(r, "name", "") == "notes_images" for r in app.routes)


def test_signed_url_verify_unit():
    u = signed_url.sign("t1", "a" * 32 + ".png", ttl=60, now=1000)
    exp = re.search(r"exp=(\d+)", u).group(1)
    sig = re.search(r"sig=([0-9a-f]+)", u).group(1)
    assert signed_url.verify("t1", "a" * 32 + ".png", exp, sig, now=1000)
    assert not signed_url.verify("t2", "a" * 32 + ".png", exp, sig, now=1000)
    assert not signed_url.verify("t1", "a" * 32 + ".png", exp, sig, now=2000)
