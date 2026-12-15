"""
Client IP resolution (P0 S17).

The previous code trusted the FIRST X-Forwarded-For entry, which the client
controls (Nginx uses $proxy_add_x_forwarded_for, which appends). Now:
  - if the TCP peer is a trusted local proxy (Nginx on loopback), use
    X-Real-IP, which Nginx overwrites with $remote_addr;
  - otherwise use the TCP peer address.
X-Forwarded-For is never used for security decisions.
"""
import ipaddress

from starlette.requests import Request

TRUSTED_PROXIES = frozenset({"127.0.0.1", "::1"})


def client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    if peer in TRUSTED_PROXIES:
        real_ip = (request.headers.get("X-Real-IP") or "").strip()
        if real_ip:
            try:
                return str(ipaddress.ip_address(real_ip))
            except ValueError:
                pass                        # not an IP: fall back to the peer address
    return peer or "unknown"
