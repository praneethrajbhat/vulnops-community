"""Focused regressions for operating modes, provider mocks and the synthetic seed."""
import asyncio
import csv
from datetime import date
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.api.vm.connections import require_standard_mode
from app.config import get_settings
from app.main import app
from app.models.user import UserRole
from app.services.authz import DEMO_READ_ONLY, enforce_demo_viewer
from app.services.vm import connections, demo_data, ingest, intune_integration, integration_jobs


def test_api_health_and_removed_endpoints():
    async def requests():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://example.org") as client:
            response = await client.get("/health")
            assert response.json() == {"status": "ok"}
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            for path in ("/api/settings/ai-keys", "/api/settings/backup/db", "/api/intel"):
                assert (await client.get(path)).status_code == 404

    async def bounded():
        await asyncio.wait_for(requests(), timeout=5)

    asyncio.run(bounded())


def test_demo_policy_and_worker_stop_before_database_access(monkeypatch):
    settings = get_settings()
    tenant = SimpleNamespace(features={"demo_data": True})
    db = SimpleNamespace(get=lambda *args: tenant)
    viewer = SimpleNamespace(role=UserRole.TENANT_USER, tenant_id="fixture", vm_all_estates=False,
                             permissions=[DEMO_READ_ONLY])
    monkeypatch.setattr(settings, "APP_MODE", "demo")
    enforce_demo_viewer(db, viewer, "POST", "/api/vm/search")
    with pytest.raises(HTTPException, match="read-only"):
        enforce_demo_viewer(db, viewer, "DELETE", "/api/vm/assets/test")
    with pytest.raises(HTTPException, match="disabled"):
        require_standard_mode()
    assert integration_jobs.collect_dispatch(None) == []
    assert integration_jobs.run(None, "mock-job") is None
    monkeypatch.setattr(settings, "APP_MODE", "standard")
    require_standard_mode()
    with pytest.raises(HTTPException, match="unavailable"):
        enforce_demo_viewer(db, viewer, "GET", "/api/vm/me")


def test_customer_independent_asset_owner_routing():
    estates = [
        SimpleNamespace(code="ENG", asset_owner_tags=["Engineering", "Shared"]),
        SimpleNamespace(code="OPS", asset_owner_tags=["Operations", "Shared"]),
    ]
    staged = {"assets": {"a": {"owner_tags": ["ENGINEERING"]}, "b": {"owner_tags": ["shared"]},
                         "c": {"owner_tags": ["unassigned"]}}, "findings": [(None, None, key) for key in "abc"]}
    assets, totals, unmatched = ingest.owner_split(staged, ingest.owner_tag_map(estates))
    assert assets == {"a": {"ENG"}, "b": {"OPS", "ENG"}, "c": set()}
    assert totals == {"ENG": 2, "OPS": 1}
    assert unmatched == 1


def test_synthetic_generator_produces_valid_scanner_csv(tmp_path):
    path = tmp_path / "fictional.csv"
    start = date(2026, 10, 9)
    rows = list(demo_data.rows(0, 0, 5, start, demo_data.Profile()))
    assert rows == list(demo_data.rows(0, 0, 5, start, demo_data.Profile()))
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=demo_data.COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    parsed = ingest.parse_weekly(str(path))
    assert parsed["stats"].get("bad_rows", 0) == 0
    assert parsed["stats"]["open_active_new"] > 0
    assert parsed["stats"]["fixed_rows"] > 0
    assert all(asset["fqdn"].endswith(".example") for asset in parsed["assets"].values())


def test_mock_tenable_connection_check(monkeypatch):
    def reply(request):
        assert request.url.host == "cloud.tenable.com"
        assert request.headers["X-ApiKeys"] == "accessKey=fixture-access;secretKey=fixture-secret"
        return httpx.Response(200, json={})

    monkeypatch.setattr(connections, "provider_client",
                        lambda: httpx.Client(transport=httpx.MockTransport(reply)))
    assert connections.check(SimpleNamespace(provider="tenable"),
                             {"access_key": "fixture-access", "secret_key": "fixture-secret"}) == "ok"


def test_mock_intune_inventory_is_prefix_filtered():
    def reply(request):
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "fictional-token"})
        assert request.url.host == "graph.microsoft.com"
        return httpx.Response(200, json={"value": [
            {"id": "device-1", "deviceName": "demo-desktop", "operatingSystem": "Windows"},
            {"id": "device-2", "deviceName": "other-desktop", "operatingSystem": "Windows"},
        ]})

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        token = connections.graph_token(client, str(uuid4()), {"client_id": str(uuid4()), "client_secret": "fixture"})
        devices = intune_integration._inventory(client, token, "demo-")
    assert [device["name"] for device in devices] == ["demo-desktop"]
