"""Controlled Test Website and Fault Control FastAPI Applications.

Runs two clean, isolated FastAPI apps:
1. target_app: Monitored endpoints (/, /health, /status, /_live) reflecting active faults.
2. control_app: Authenticated fault-injection control API (/control/*) isolated from target probes.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hmac
import logging
from typing import Any, Awaitable, Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import config
from chaos_target.cert_manager import CertMode, TestCertificateManager
from chaos_target.fault_state import ChaosTargetState, FaultConfig

logger = logging.getLogger("aiops.chaos_target.app")

# Predictable baseline padding so normal responses maintain consistent size
BASELINE_MESSAGE = "Controlled Chaos Target Website - Normal Operation"


class SSLSwitchRequest(BaseModel):
    """Request schema to switch test TLS certificate mode."""

    mode: CertMode = "valid"
    days_until_expiry: int | None = None
    self_signed: bool = False


class ConnectionToggleRequest(BaseModel):
    """Request schema to toggle target HTTP/HTTPS listener availability."""

    enabled: bool = Field(
        ..., description="True to serve traffic; False to simulate outage."
    )


def create_target_apps(
    state: ChaosTargetState | None = None,
    cert_manager: TestCertificateManager | None = None,
    on_ssl_reload: Callable[[], Awaitable[None]] | None = None,
    on_connection_toggle: Callable[[bool], Awaitable[None]] | None = None,
    api_token: str | None = None,
) -> tuple[FastAPI, FastAPI, ChaosTargetState, TestCertificateManager]:
    """Build target and control FastAPI apps sharing a controlled runtime state."""
    target_state = state or ChaosTargetState()
    certs = cert_manager or TestCertificateManager()
    expected_token = api_token if api_token is not None else config.CHAOS_API_TOKEN

    def verify_control_token(
        x_chaos_token: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> None:
        """Require valid control token on all chaos target control endpoints."""
        token = x_chaos_token
        if not token and authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing chaos target control credentials.",
            )
        if not hmac.compare_digest(token, expected_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid chaos target control credentials.",
            )

    # ------------------------------------------------------------------
    # 1. Target Website Application (monitored ports 8080 / 8443)
    # ------------------------------------------------------------------
    target_app = FastAPI(
        title="AIOps Controlled Chaos Test Website",
        version="1.0.0",
        description="Isolated test target service monitored during chaos experiments.",
    )

    async def _serve_with_faults(endpoint_name: str) -> Response:
        if target_state.config.connection_drop:
            # Close/abort request to simulate abrupt network failure
            raise ConnectionResetError("Simulated connection failure on chaos target")

        delay_sec = target_state.compute_delay_seconds()
        if delay_sec > 0:
            await asyncio.sleep(delay_sec)

        injected_status = target_state.should_return_http_error()
        now_iso = datetime.now(timezone.utc).isoformat()
        if injected_status is not None:
            return JSONResponse(
                status_code=injected_status,
                content={
                    "service": "aiops-chaos-target",
                    "endpoint": endpoint_name,
                    "status": "error",
                    "http_status": injected_status,
                    "fault_injected": True,
                    "timestamp": now_iso,
                },
            )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "service": "aiops-chaos-target",
                "endpoint": endpoint_name,
                "status": "healthy" if endpoint_name == "health" else "ok",
                "message": BASELINE_MESSAGE,
                "injected_delay_ms": round(delay_sec * 1000.0, 2),
                "timestamp": now_iso,
            },
        )

    @target_app.get("/", tags=["Target"])
    async def target_root() -> Response:
        return await _serve_with_faults("root")

    @target_app.get("/health", tags=["Target"])
    async def target_health() -> Response:
        return await _serve_with_faults("health")

    @target_app.get("/status", tags=["Target"])
    async def target_status() -> Response:
        return await _serve_with_faults("status")

    @target_app.get("/_live", tags=["Internal"])
    async def container_liveness() -> dict[str, Any]:
        """Unaffected liveness endpoint for Docker health checks."""
        return {
            "status": "alive",
            "listeners_enabled": target_state.listeners_enabled,
        }

    # ------------------------------------------------------------------
    # 2. Control Plane Application (isolated control port 8081)
    # ------------------------------------------------------------------
    control_app = FastAPI(
        title="AIOps Chaos Target Control API",
        version="1.0.0",
        description="Authenticated control plane for injecting/clearing target faults.",
    )

    @control_app.get("/control/health", tags=["Control"])
    async def control_health() -> dict[str, Any]:
        return {
            "status": "healthy",
            "listeners_enabled": target_state.listeners_enabled,
            "ssl_mode": (
                certs.current_metadata.mode if certs.current_metadata else "none"
            ),
        }

    @control_app.get(
        "/control/state",
        dependencies=[Depends(verify_control_token)],
        tags=["Control"],
    )
    async def get_control_state() -> dict[str, Any]:
        data = target_state.status_dict()
        data["ssl"] = (
            certs.current_metadata.to_dict() if certs.current_metadata else None
        )
        return data

    @control_app.post(
        "/control/fault",
        dependencies=[Depends(verify_control_token)],
        tags=["Control"],
    )
    async def set_fault(payload: FaultConfig) -> dict[str, Any]:
        logger.info("Applying fault config on chaos target: %s", payload.model_dump())
        return target_state.apply_fault(payload)

    @control_app.post(
        "/control/reset",
        dependencies=[Depends(verify_control_token)],
        tags=["Control"],
    )
    async def reset_faults() -> dict[str, Any]:
        logger.info("Resetting chaos target to healthy baseline state.")
        if not target_state.listeners_enabled and on_connection_toggle is not None:
            await on_connection_toggle(True)
        if certs.current_metadata and certs.current_metadata.mode != "valid":
            certs.issue_certificate(mode="valid")
            if on_ssl_reload is not None:
                await on_ssl_reload()
        return target_state.reset()

    @control_app.post(
        "/control/ssl",
        dependencies=[Depends(verify_control_token)],
        tags=["Control"],
    )
    async def switch_ssl_certificate(payload: SSLSwitchRequest) -> dict[str, Any]:
        meta = certs.issue_certificate(
            mode=payload.mode,
            days_until_expiry=payload.days_until_expiry,
            self_signed=payload.self_signed,
        )
        if on_ssl_reload is not None:
            await on_ssl_reload()
        return meta.to_dict()

    @control_app.post(
        "/control/connection",
        dependencies=[Depends(verify_control_token)],
        tags=["Control"],
    )
    async def toggle_connection(payload: ConnectionToggleRequest) -> dict[str, Any]:
        target_state.listeners_enabled = payload.enabled
        target_state.config.connection_drop = not payload.enabled
        if on_connection_toggle is not None:
            await on_connection_toggle(payload.enabled)
        return {
            "listeners_enabled": target_state.listeners_enabled,
            "connection_drop": target_state.config.connection_drop,
        }

    return target_app, control_app, target_state, certs


target_app, control_app, default_state, default_cert_manager = create_target_apps()
