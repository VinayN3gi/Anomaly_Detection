"""Chaos Engineering Target Control Client (HTTP & Optional Toxiproxy)."""

from __future__ import annotations

import logging
from typing import Any

import httpx

import config
from chaos_target.fault_state import FaultConfig

logger = logging.getLogger("aiops.chaos.client")


class ChaosTargetError(RuntimeError):
    """Raised when communicating with the controlled chaos target fails."""


class ChaosTargetClient:
    """Async HTTP client controlling faults on the dedicated chaos test website."""

    def __init__(
        self,
        control_url: str | None = None,
        api_token: str | None = None,
        toxiproxy_url: str | None = None,
        toxiproxy_enabled: bool | None = None,
        timeout: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.control_url = (control_url or config.CHAOS_TARGET_CONTROL_URL).rstrip("/")
        self.api_token = api_token if api_token is not None else config.CHAOS_API_TOKEN
        self.toxiproxy_url = (toxiproxy_url or config.TOXIPROXY_API_URL).rstrip("/")
        self.toxiproxy_enabled = (
            config.TOXIPROXY_ENABLED if toxiproxy_enabled is None else toxiproxy_enabled
        )
        self.timeout = timeout
        self.transport = transport

    def _headers(self) -> dict[str, str]:
        return {"X-Chaos-Token": self.api_token}

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.control_url,
            headers=self._headers(),
            timeout=self.timeout,
            transport=self.transport,
        )

    async def get_state(self) -> dict[str, Any]:
        """Fetch current fault and SSL state from the controlled test target."""
        async with self._client() as client:
            resp = await client.get("/control/state")
            resp.raise_for_status()
            return resp.json()

    async def apply_fault(self, fault_config: FaultConfig) -> dict[str, Any]:
        """Activate a fault configuration on the controlled test target."""
        async with self._client() as client:
            resp = await client.post(
                "/control/fault",
                json=fault_config.model_dump(),
            )
            if resp.status_code >= 400:
                raise ChaosTargetError(
                    f"Failed to apply fault on target ({resp.status_code}): {resp.text}"
                )
            return resp.json()

    async def reset_target(self) -> dict[str, Any]:
        """Reset all injected faults, listeners, and SSL certificates on the target."""
        if self.toxiproxy_enabled:
            await self.set_toxiproxy_state(enabled=True)

        async with self._client() as client:
            resp = await client.post("/control/reset")
            if resp.status_code >= 400:
                raise ChaosTargetError(
                    f"Failed to reset chaos target ({resp.status_code}): {resp.text}"
                )
            return resp.json()

    async def set_ssl_mode(
        self,
        mode: str = "valid",
        days_until_expiry: int | None = None,
        self_signed: bool = False,
    ) -> dict[str, Any]:
        """Swap the test TLS certificate on the controlled HTTPS endpoint."""
        payload: dict[str, Any] = {"mode": mode, "self_signed": self_signed}
        if days_until_expiry is not None:
            payload["days_until_expiry"] = days_until_expiry

        async with self._client() as client:
            resp = await client.post("/control/ssl", json=payload)
            if resp.status_code >= 400:
                raise ChaosTargetError(
                    f"Failed to switch SSL mode ({resp.status_code}): {resp.text}"
                )
            return resp.json()

    async def set_connection_enabled(
        self, enabled: bool, method: str = "listener"
    ) -> dict[str, Any]:
        """Enable or disable target network connectivity for connection outage tests."""
        if method == "toxiproxy" and self.toxiproxy_enabled:
            await self.set_toxiproxy_state(enabled=enabled)
            return {"listeners_enabled": enabled, "method": "toxiproxy"}

        async with self._client() as client:
            resp = await client.post("/control/connection", json={"enabled": enabled})
            if resp.status_code >= 400:
                raise ChaosTargetError(
                    f"Failed to toggle target connection ({resp.status_code}): {resp.text}"
                )
            return resp.json()

    async def set_toxiproxy_state(
        self, enabled: bool, proxy_name: str = "chaos_http"
    ) -> None:
        """Enable or disable the isolated Toxiproxy listener when enabled."""
        try:
            async with httpx.AsyncClient(
                base_url=self.toxiproxy_url, timeout=self.timeout
            ) as client:
                await client.post(
                    f"/proxies/{proxy_name}",
                    json={"enabled": enabled},
                )
        except Exception as exc:
            logger.warning("Toxiproxy state update failed (%s): %s", proxy_name, exc)
