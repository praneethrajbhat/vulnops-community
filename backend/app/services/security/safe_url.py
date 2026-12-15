"""
SSRF-safe HTTP fetch for the intel crawler (P0 S15).

Rules, applied to the initial URL and to EVERY redirect hop:
  - scheme http/https only; port 80 or 443 only; no user:pass@ in the URL
  - the hostname is resolved once; EVERY resolved address must be public
    (rejects loopback, private, link-local incl. 169.254.169.254 metadata,
    CGNAT 100.64/10, unspecified, multicast, reserved, IPv4-mapped/6to4/
    Teredo forms of those, and site-local IPv6)
  - the connection is made to the already-validated IP (no second DNS
    lookup, so DNS rebinding cannot swap the address); TLS still verifies
    the certificate against the original hostname (SNI + assert_hostname)
  - redirects are followed manually, at most MAX_REDIRECTS
  - connect/read timeouts and an overall deadline
  - response body capped at MAX_BYTES; only text/html, text/plain,
    application/xhtml+xml are accepted
"""
import ipaddress
import socket
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3

ALLOWED_SCHEMES = {"http": 80, "https": 443}
ALLOWED_PORTS = {80, 443}
MAX_REDIRECTS = 3
MAX_BYTES = 2 * 1024 * 1024
CONNECT_TIMEOUT = 3.0
READ_TIMEOUT = 10.0
TOTAL_DEADLINE = 20.0
ALLOWED_CONTENT_TYPES = ("text/html", "text/plain", "application/xhtml+xml")
USER_AGENT = "VulnOps-Intel-Crawler/1.1"
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    "100.64.0.0/10", "169.254.0.0/16", "0.0.0.0/8", "192.0.0.0/24", "198.18.0.0/15",
    "fec0::/10", "64:ff9b::/96",
)]


class UnsafeURL(ValueError):
    """The URL (or a redirect target) is not allowed. Message is safe to store."""


@dataclass
class FetchResult:
    status: int
    url: str
    content_type: str
    text: str
    truncated: bool


def _ip_is_public(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        for embedded in (ip.ipv4_mapped, ip.sixtofour, (ip.teredo or (None, None))[1]):
            if embedded is not None and not _ip_is_public(embedded):
                return False
    if any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version):
        return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified
                                 or ip.is_loopback or ip.is_link_local or ip.is_private)


def _resolve_public(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise UnsafeURL("host could not be resolved")
    addrs = []
    for info in infos:
        try:
            addrs.append(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
        except ValueError:
            raise UnsafeURL("host resolved to an invalid address")
    if not addrs:
        raise UnsafeURL("host could not be resolved")
    if not all(_ip_is_public(a) for a in addrs):
        raise UnsafeURL("host resolves to a non-public address")
    return str(addrs[0])


def check_url(url: str) -> tuple[str, str, int, str]:
    """Validate a URL; return (scheme, host, port, ip). Raises UnsafeURL."""
    if not isinstance(url, str) or len(url) > 2048:
        raise UnsafeURL("invalid URL")
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        raise UnsafeURL("invalid URL")
    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURL("only http and https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise UnsafeURL("credentials in URLs are not allowed")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise UnsafeURL("URL has no host")
    port = port or ALLOWED_SCHEMES[scheme]
    if port not in ALLOWED_PORTS:
        raise UnsafeURL("only ports 80 and 443 are allowed")
    return scheme, host, port, _resolve_public(host, port)


def _open(scheme: str, host: str, port: int, ip: str, path: str, timeout: urllib3.Timeout):
    """Open one request to the validated IP. Separate for testability."""
    headers = {"Host": host if port == ALLOWED_SCHEMES[scheme] else f"{host}:{port}",
               "User-Agent": USER_AGENT, "Accept": "text/html,text/plain;q=0.9"}
    if scheme == "https":
        pool = urllib3.HTTPSConnectionPool(ip, port, server_hostname=host, assert_hostname=host,
                                           cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(),
                                           timeout=timeout, retries=False, maxsize=1)
    else:
        pool = urllib3.HTTPConnectionPool(ip, port, timeout=timeout, retries=False, maxsize=1)
    return pool.urlopen("GET", path, headers=headers, redirect=False, retries=False,
                        preload_content=False)


def fetch(url: str, max_bytes: int = MAX_BYTES) -> FetchResult:
    deadline = time.monotonic() + TOTAL_DEADLINE
    for _ in range(MAX_REDIRECTS + 1):
        scheme, host, port, ip = check_url(url)
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise UnsafeURL("fetch deadline exceeded")
        timeout = urllib3.Timeout(connect=min(CONNECT_TIMEOUT, remaining),
                                  read=min(READ_TIMEOUT, remaining))
        try:
            resp = _open(scheme, host, port, ip, path, timeout)
        except urllib3.exceptions.HTTPError:
            raise UnsafeURL("fetch failed")
        try:
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                if not location:
                    raise UnsafeURL("redirect without location")
                url = urljoin(url, location)
                continue
            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype not in ALLOWED_CONTENT_TYPES:
                raise UnsafeURL("unsupported content type")
            body, truncated = b"", False
            for chunk in resp.stream(64 * 1024):
                body += chunk
                if len(body) > max_bytes:
                    body, truncated = body[:max_bytes], True
                    break
                if time.monotonic() > deadline:
                    raise UnsafeURL("fetch deadline exceeded")
            charset = "utf-8"
            for part in (resp.headers.get("Content-Type") or "").split(";")[1:]:
                if part.strip().lower().startswith("charset="):
                    charset = part.split("=", 1)[1].strip() or charset
            try:
                text = body.decode(charset, errors="replace")
            except LookupError:
                text = body.decode("utf-8", errors="replace")
            return FetchResult(resp.status, url, ctype, text, truncated)
        finally:
            resp.release_conn()
    raise UnsafeURL("too many redirects")
