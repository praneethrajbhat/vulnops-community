"""Provider authentication and credentials bound to the connection's scope."""
import base64
import json
import os
from uuid import UUID

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings
from app.models.vm import VmConnection

TENABLE_URL = "https://cloud.tenable.com"
GRAPH_URL = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices"
TOKEN_ORIGIN = "https://login.microsoftonline.com"


def _cipher():
    key = bytes.fromhex(get_settings().ENCRYPTION_KEY.strip())
    if len(key) != 32:
        raise ValueError("Invalid integration encryption key")
    return AESGCM(key)


def _binding(conn: VmConnection) -> bytes:
    return json.dumps(["vm-connection-v1", conn.tenant_id, conn.estate_id, conn.id, conn.provider,
                       conn.source_account, conn.version], separators=(",", ":")).encode()


def seal(conn: VmConnection, secrets: dict) -> str:
    nonce = os.urandom(12)
    encrypted = _cipher().encrypt(nonce, json.dumps(secrets).encode(), _binding(conn))
    return base64.b64encode(nonce + encrypted).decode("ascii")


def unseal(conn: VmConnection) -> dict:
    data = base64.b64decode(conn.encrypted_credentials, validate=True)
    return json.loads(_cipher().decrypt(data[:12], data[12:], _binding(conn)))


def provider_client() -> httpx.Client:
    return httpx.Client(timeout=httpx.Timeout(6.0, connect=3.0), follow_redirects=False, trust_env=False)


def bounded_json(response, limit: int):
    content = bytearray()
    for chunk in response.iter_bytes(chunk_size=8192):
        if len(content) + len(chunk) > limit:
            raise ValueError("Provider response was too large")
        content.extend(chunk)
    return json.loads(content)


def tenable_headers(secrets: dict) -> dict:
    return {"X-ApiKeys": f"accessKey={secrets['access_key']};secretKey={secrets['secret_key']}",
            "Accept": "application/json"}


def graph_token(client, account: str, secrets: dict) -> str:
    url = f"{TOKEN_ORIGIN}/{UUID(account)}/oauth2/v2.0/token"
    with client.stream("POST", url, data={"client_id": secrets["client_id"], "client_secret": secrets["client_secret"],
                                         "grant_type": "client_credentials", "scope": "https://graph.microsoft.com/.default"}) as result:
        result.raise_for_status()
        token = bounded_json(result, 65536)["access_token"]
    if not isinstance(token, str) or not token or len(token) > 16384:
        raise ValueError("Invalid provider token")
    return token


def _tenable_check(client, conn, secrets):
    with client.stream("GET", TENABLE_URL + "/filters/workbenches/vulnerabilities", headers=tenable_headers(secrets)) as response:
        return response.status_code


def _graph_check(client, conn, secrets):
    token = graph_token(client, conn.source_account, secrets)
    with client.stream("GET", GRAPH_URL, params={"$top": 1, "$select": "id"},
                       headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}) as response:
        return response.status_code


CHECKS = {"tenable": _tenable_check, "intune": _graph_check}


def check(conn: VmConnection, secrets: dict) -> str:
    try:
        with provider_client() as client:
            status = CHECKS[conn.provider](client, conn, secrets)
    except httpx.HTTPStatusError as error:
        status = error.response.status_code
    except (httpx.RequestError, ValueError, TypeError, KeyError):
        return "unavailable"
    if status == 200:
        return "ok"
    return "denied" if status in (400, 401, 403) else "unavailable"
