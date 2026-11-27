"""Unit and Integration Tests for the Controlled Chaos Test Website (Phase 4)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient
import httpx
import pytest

from chaos_target.app import create_target_apps
from chaos_target.cert_manager import TestCertificateManager
from chaos_target.fault_state import ChaosTargetState, FaultConfig


@pytest.fixture
def target_bundle(tmp_path: Path):
    """Build isolated target + control apps backed by temporary certificate dir."""
    state = ChaosTargetState()
    certs = TestCertificateManager(cert_dir=tmp_path / "certs")
    certs.issue_certificate(mode="valid")
    ssl_reload = AsyncMock()
    conn_toggle = AsyncMock()
    t_app, c_app, _, _ = create_target_apps(
        state=state,
        cert_manager=certs,
        on_ssl_reload=ssl_reload,
        on_connection_toggle=conn_toggle,
        api_token="test-token",
    )
    return {
        "target_app": t_app,
        "control_app": c_app,
        "state": state,
        "certs": certs,
        "ssl_reload": ssl_reload,
        "conn_toggle": conn_toggle,
    }


class TestChaosTestWebsite:
    """Validate normal behavior, fault injection modes, auth, and certs."""

    def test_normal_healthy_endpoints(self, target_bundle) -> None:
        client = TestClient(target_bundle["target_app"])

        for path in ("/", "/health", "/status", "/_live"):
            res = client.get(path)
            assert res.status_code == 200

        root_a = client.get("/").json()
        root_b = client.get("/").json()
        assert root_a["service"] == "aiops-chaos-target"
        assert root_a["status"] == "ok"
        assert root_a["injected_delay_ms"] == 0.0
        # Predictable payload structure & size
        assert abs(len(client.get("/").content) - len(client.get("/").content)) < 16
        assert client.get("/health").json()["status"] == "healthy"
        assert root_b["endpoint"] == "root"

    def test_control_plane_requires_valid_token(self, target_bundle) -> None:
        ctrl = TestClient(target_bundle["control_app"])

        assert ctrl.get("/control/health").status_code == 200
        assert ctrl.get("/control/state").status_code == 401
        assert (
            ctrl.post("/control/reset", headers={"X-Chaos-Token": "wrong"}).status_code
            == 403
        )
        assert (
            ctrl.get(
                "/control/state", headers={"X-Chaos-Token": "test-token"}
            ).status_code
            == 200
        )

    @pytest.mark.asyncio
    async def test_fixed_and_random_latency_injection(self, target_bundle) -> None:
        state: ChaosTargetState = target_bundle["state"]
        ctrl_transport = httpx.ASGITransport(app=target_bundle["control_app"])
        target_transport = httpx.ASGITransport(app=target_bundle["target_app"])

        async with (
            httpx.AsyncClient(
                base_url="http://ctrl",
                transport=ctrl_transport,
                headers={"X-Chaos-Token": "test-token"},
            ) as ctrl,
            httpx.AsyncClient(
                base_url="http://target", transport=target_transport
            ) as tgt,
        ):
            # Apply 120ms fixed latency
            res = await ctrl.post(
                "/control/fault",
                json={"latency_mode": "fixed", "fixed_latency_ms": 120.0},
            )
            assert res.status_code == 200

            r_slow = await tgt.get("/")
            assert r_slow.status_code == 200
            assert r_slow.json()["injected_delay_ms"] >= 115.0

            # Random latency within bounds
            await ctrl.post(
                "/control/fault",
                json={
                    "latency_mode": "random",
                    "min_latency_ms": 50.0,
                    "max_latency_ms": 120.0,
                },
            )
            delays = [state.compute_delay_seconds() * 1000.0 for _ in range(10)]
            assert all(50.0 <= d <= 120.0 for d in delays)

            # Reset returns delay to 0
            await ctrl.post("/control/reset")
            r_fast = await tgt.get("/")
            assert r_fast.json()["injected_delay_ms"] == 0.0

    def test_gradual_degradation_ramp_computation(self) -> None:
        state = ChaosTargetState()
        start = datetime(2026, 11, 27, 10, 0, 0, tzinfo=timezone.utc)
        state.fault_started_at = start
        state.config = FaultConfig(
            latency_mode="gradual",
            start_latency_ms=150.0,
            target_latency_ms=3000.0,
            ramp_duration_seconds=300.0,
        )

        d0 = state.compute_delay_seconds(start) * 1000.0
        d_mid = state.compute_delay_seconds(start + timedelta(seconds=150)) * 1000.0
        d_end = state.compute_delay_seconds(start + timedelta(seconds=300)) * 1000.0
        d_post = state.compute_delay_seconds(start + timedelta(seconds=450)) * 1000.0

        assert pytest.approx(d0, abs=1.0) == 150.0
        assert pytest.approx(d_mid, abs=5.0) == 1575.0
        assert pytest.approx(d_end, abs=1.0) == 3000.0
        assert pytest.approx(d_post, abs=1.0) == 3000.0

    @pytest.mark.parametrize("status_code", [500, 502, 503])
    def test_http_5xx_and_burst_and_recovery(
        self, target_bundle, status_code: int
    ) -> None:
        ctrl = TestClient(target_bundle["control_app"])
        tgt = TestClient(target_bundle["target_app"])
        headers = {"X-Chaos-Token": "test-token"}

        # Burst of 2 errors followed by normal 200s
        resp = ctrl.post(
            "/control/fault",
            headers=headers,
            json={
                "http_error_status": status_code,
                "error_rate": 0.0,
                "burst_count": 2,
            },
        )
        assert resp.status_code == 200
        assert tgt.get("/").status_code == status_code
        assert tgt.get("/status").status_code == status_code
        assert tgt.get("/").status_code == 200

        # Sustained rate=1.0 then recovery
        ctrl.post(
            "/control/fault",
            headers=headers,
            json={"http_error_status": status_code, "error_rate": 1.0},
        )
        assert tgt.get("/health").status_code == status_code
        assert tgt.get("/_live").status_code == 200  # Liveness remains healthy

        ctrl.post("/control/reset", headers=headers)
        assert tgt.get("/").status_code == 200
        assert tgt.get("/health").status_code == 200

    def test_connection_toggle_and_drop(self, target_bundle) -> None:
        ctrl = TestClient(target_bundle["control_app"])
        tgt = TestClient(target_bundle["target_app"], raise_server_exceptions=True)
        headers = {"X-Chaos-Token": "test-token"}

        res = ctrl.post("/control/connection", headers=headers, json={"enabled": False})
        assert res.status_code == 200
        assert res.json()["listeners_enabled"] is False
        assert target_bundle["conn_toggle"].await_count == 1

        with pytest.raises(ConnectionResetError):
            tgt.get("/")

        ctrl.post("/control/reset", headers=headers)
        assert tgt.get("/").status_code == 200

    def test_ssl_certificate_generation_and_rotation(self, target_bundle) -> None:
        ctrl = TestClient(target_bundle["control_app"])
        certs: TestCertificateManager = target_bundle["certs"]
        headers = {"X-Chaos-Token": "test-token"}

        # Expired cert
        r_exp = ctrl.post("/control/ssl", headers=headers, json={"mode": "expired"})
        assert r_exp.status_code == 200
        exp_data = r_exp.json()
        assert exp_data["mode"] == "expired"
        assert exp_data["days_remaining"] < 0
        assert "key" not in exp_data["cert_path"].lower()
        assert Path(certs.leaf_cert_path).exists()

        # Almost expired cert
        r_near = ctrl.post(
            "/control/ssl",
            headers=headers,
            json={"mode": "almost_expired", "days_until_expiry": 3},
        )
        assert r_near.status_code == 200
        assert 1 <= r_near.json()["days_remaining"] <= 3

        # Reset restores valid cert
        ctrl.post("/control/reset", headers=headers)
        assert certs.current_metadata is not None
        assert certs.current_metadata.mode == "valid"
        assert certs.current_metadata.days_remaining > 30
