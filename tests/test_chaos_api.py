"""API Integration & Authorization Tests for Chaos Endpoints (Phase 4)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
import pytest

from api.app import app, chaos_engine, chaos_scheduler, scheduler, service
from api.chaos_router import set_chaos_engine
from chaos.engine import ChaosEngine
from chaos.target_client import ChaosTargetClient
from chaos_target.app import create_target_apps
from chaos_target.cert_manager import TestCertificateManager
from chaos_target.fault_state import ChaosTargetState
import config
from database.chaos_repository import ChaosRepository
from database.db import init_db
from monitoring.engine import WebsiteCheckResult


@pytest.fixture
def chaos_api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Configure isolated API TestClient with chaos target transport and auth token."""
    db_file = tmp_path / "chaos_api_test.db"
    init_db(db_file)
    service.db_path = db_file
    scheduler.db_path = db_file

    monkeypatch.setattr(config, "CHAOS_ENABLED", True)
    monkeypatch.setattr(config, "CHAOS_API_TOKEN", "secret-chaos-admin-token")
    monkeypatch.setattr(config, "CHAOS_ALLOWED_HOSTS", ("chaos-target",))
    monkeypatch.setattr(
        "monitoring.security.resolve_and_validate_hostname",
        lambda host: ["10.99.0.10"] if host == "chaos-target" else ["93.184.216.34"],
    )

    mock_check = WebsiteCheckResult(
        url="http://chaos-target:8080/",
        timestamp="2026-11-27T10:00:00Z",
        is_up=True,
        status="UP",
        http_status_code=200,
        response_time_ms=18.0,
        ttfb_ms=12.0,
        dns_time_ms=2.0,
        ssl_valid=None,
        ssl_expiry_date=None,
        ssl_days_remaining=None,
        response_size_bytes=256,
        redirect_count=0,
        resolved_ip="10.99.0.10",
        error_message=None,
    )
    monkeypatch.setattr(
        "services.website_service.check_website_async",
        lambda *args, **kwargs: pytest.importorskip("asyncio").sleep(
            0, result=mock_check
        ),
    )

    state = ChaosTargetState()
    certs = TestCertificateManager(cert_dir=tmp_path / "certs")
    certs.issue_certificate(mode="valid")
    _, c_app, _, _ = create_target_apps(
        state=state, cert_manager=certs, api_token="secret-chaos-admin-token"
    )
    repo = ChaosRepository(db_url_or_path=db_file)
    test_engine = ChaosEngine(
        repository=repo,
        target_client=ChaosTargetClient(
            control_url="http://chaos-target:8081",
            api_token="secret-chaos-admin-token",
            transport=httpx.ASGITransport(app=c_app),
        ),
    )
    set_chaos_engine(test_engine)

    with (
        patch.object(scheduler, "start", return_value=None),
        patch.object(chaos_scheduler, "startup", return_value=None),
    ):
        with TestClient(app) as tc:
            yield tc, test_engine

    # Restore global engine binding cleanly after test
    set_chaos_engine(chaos_engine)


class TestChaosAPI:
    """Verify authorization, validation, execution, and label query endpoints."""

    def test_chaos_endpoints_require_authorization(
        self, chaos_api_client, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client, _ = chaos_api_client

        # Missing credentials -> 401
        assert client.get("/api/chaos/experiments").status_code == 401
        assert (
            client.post(
                "/api/chaos/experiments",
                json={"website_id": 1, "scenario_name": "normal_baseline"},
            ).status_code
            == 401
        )

        # Invalid token -> 403
        bad_headers = {"X-Chaos-Token": "wrong-token"}
        assert (
            client.get("/api/chaos/experiments", headers=bad_headers).status_code == 403
        )

        # Valid Bearer token -> 200
        bearer_headers = {"Authorization": "Bearer secret-chaos-admin-token"}
        res = client.get("/api/chaos/scenarios", headers=bearer_headers)
        assert res.status_code == 200
        assert len(res.json()) == 7

        # Disabled CHAOS_ENABLED -> 403 even with valid token
        monkeypatch.setattr(config, "CHAOS_ENABLED", False)
        assert (
            client.get("/api/chaos/experiments", headers=bearer_headers).status_code
            == 403
        )

    def test_rejects_experiment_targeting_non_controlled_website(
        self, chaos_api_client
    ) -> None:
        client, _ = chaos_api_client
        headers = {"X-Chaos-Token": "secret-chaos-admin-token"}

        # Register a normal public website
        reg = client.post(
            "/api/v1/websites", json={"url": "https://example.com", "name": "Public"}
        )
        assert reg.status_code == 201
        public_id = reg.json()["id"]

        # Attempt chaos experiment against public site -> HTTP 403
        exp_res = client.post(
            "/api/chaos/experiments",
            headers=headers,
            json={"website_id": public_id, "scenario_name": "latency_spike"},
        )
        assert exp_res.status_code == 403
        assert "Target Restriction Error" in exp_res.json()["detail"]

    def test_validates_invalid_fault_parameters(self, chaos_api_client) -> None:
        client, _ = chaos_api_client
        headers = {"X-Chaos-Token": "secret-chaos-admin-token"}

        bad_payload = {
            "website_id": 1,
            "name": "Invalid HTTP Code",
            "faults": [
                {
                    "fault_type": "http_error",
                    "duration_seconds": 30,
                    "fault_parameters": {"http_error_status": 200},
                }
            ],
        }
        res = client.post("/api/chaos/experiments", headers=headers, json=bad_payload)
        assert res.status_code == 422

    def test_full_experiment_lifecycle_and_ground_truth_endpoints(
        self, chaos_api_client
    ) -> None:
        client, _ = chaos_api_client
        headers = {"X-Chaos-Token": "secret-chaos-admin-token"}

        # 1. Register controlled chaos website
        reg = client.post(
            "/api/v1/websites",
            json={"url": "http://chaos-target:8080", "name": "Chaos Target"},
        )
        assert reg.status_code == 201
        site_id = reg.json()["id"]

        # 2. Create experiment with short latency fault
        create_res = client.post(
            "/api/chaos/experiments",
            headers=headers,
            json={
                "website_id": site_id,
                "scenario_name": "latency_spike",
                "scenario_overrides": {
                    "latency_ms": 80.0,
                    "duration_seconds": 0.25,
                },
            },
        )
        assert create_res.status_code == 201
        exp_id = create_res.json()["id"]
        event_id = create_res.json()["events"][0]["id"]

        # 3. Execute experiment synchronously via wait_for_completion=true
        start_res = client.post(
            f"/api/chaos/experiments/{exp_id}/start?wait_for_completion=true",
            headers=headers,
        )
        assert start_res.status_code == 200
        exp_data = start_res.json()
        assert exp_data["status"] == "COMPLETED"
        assert exp_data["events"][0]["status"] == "COMPLETED"
        assert exp_data["events"][0]["ground_truth_label"] == "HIGH_LATENCY"

        # Cannot re-start completed experiment -> 409
        re_start = client.post(
            f"/api/chaos/experiments/{exp_id}/start", headers=headers
        )
        assert re_start.status_code == 409

        # 4. Query experiment, events, labels, classify, and dataset endpoints
        assert (
            client.get(f"/api/chaos/experiments/{exp_id}", headers=headers).status_code
            == 200
        )
        assert len(client.get("/api/chaos/experiments", headers=headers).json()) == 1
        assert (
            client.get(f"/api/chaos/events/{event_id}", headers=headers).status_code
            == 200
        )
        assert len(client.get("/api/chaos/events", headers=headers).json()) == 1

        labels_res = client.get(f"/api/chaos/labels/website/{site_id}", headers=headers)
        assert labels_res.status_code == 200
        assert labels_res.json()[0]["ground_truth_label"] == "HIGH_LATENCY"

        # Classify timestamp right inside fault window
        ev_start = exp_data["events"][0]["actual_start_time"]
        classify_res = client.get(
            f"/api/chaos/labels/website/{site_id}/classify",
            params={"timestamp": ev_start},
            headers=headers,
        )
        assert classify_res.status_code == 200
        assert classify_res.json()["is_anomalous"] is True
        assert classify_res.json()["ground_truth_label"] == "HIGH_LATENCY"

        # Classify timestamp far in past -> NORMAL
        past_res = client.get(
            f"/api/chaos/labels/website/{site_id}/classify",
            params={"timestamp": "2020-01-01T00:00:00Z"},
            headers=headers,
        )
        assert past_res.status_code == 200
        assert past_res.json()["is_anomalous"] is False
        assert past_res.json()["ground_truth_label"] == "NORMAL"

        # Cancel a new pending experiment
        p2 = client.post(
            "/api/chaos/experiments",
            headers=headers,
            json={"website_id": site_id, "scenario_name": "normal_baseline"},
        ).json()
        cancel_res = client.post(
            f"/api/chaos/experiments/{p2['id']}/cancel", headers=headers
        )
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == "CANCELLED"
