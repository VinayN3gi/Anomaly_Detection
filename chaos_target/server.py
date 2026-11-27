"""Multi-listener Asyncio Runner for Controlled Chaos Test Website.

Runs:
- Port 8080: HTTP test target website (toggleable for connection outage experiments)
- Port 8443: HTTPS test target website (supports live certificate swap + toggle)
- Port 8081: Isolated control plane API (always reachable to inject/clear faults)
"""

from __future__ import annotations

import asyncio
import logging
import os

import uvicorn

from chaos_target.app import create_target_apps
from chaos_target.cert_manager import TestCertificateManager
from chaos_target.fault_state import ChaosTargetState

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("aiops.chaos_target.server")


class ChaosTargetRunner:
    """Manages HTTP (8080), HTTPS (8443), and Control (8081) Uvicorn listeners."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        http_port: int = 8080,
        https_port: int = 8443,
        control_port: int = 8081,
    ) -> None:
        self.host = host
        self.http_port = http_port
        self.https_port = https_port
        self.control_port = control_port

        self.state = ChaosTargetState()
        self.cert_manager = TestCertificateManager()
        self.cert_manager.issue_certificate(mode="valid")

        self.target_app, self.control_app, _, _ = create_target_apps(
            state=self.state,
            cert_manager=self.cert_manager,
            on_ssl_reload=self.reload_https_listener,
            on_connection_toggle=self.set_target_listeners,
        )

        self._http_server: uvicorn.Server | None = None
        self._https_server: uvicorn.Server | None = None
        self._http_task: asyncio.Task | None = None
        self._https_task: asyncio.Task | None = None
        self._control_server: uvicorn.Server | None = None
        self._lock = asyncio.Lock()

    async def _start_http_listener(self) -> None:
        cfg = uvicorn.Config(
            self.target_app,
            host=self.host,
            port=self.http_port,
            log_level="warning",
        )
        self._http_server = uvicorn.Server(cfg)
        self._http_server.install_signal_handlers = lambda: None
        self._http_task = asyncio.create_task(self._http_server.serve())

    async def _start_https_listener(self) -> None:
        cfg = uvicorn.Config(
            self.target_app,
            host=self.host,
            port=self.https_port,
            ssl_certfile=str(self.cert_manager.leaf_cert_path),
            ssl_keyfile=str(self.cert_manager.leaf_key_path),
            log_level="warning",
        )
        self._https_server = uvicorn.Server(cfg)
        self._https_server.install_signal_handlers = lambda: None
        self._https_task = asyncio.create_task(self._https_server.serve())

    async def _stop_target_listeners(self) -> None:
        for srv, task in (
            (self._http_server, self._http_task),
            (self._https_server, self._https_task),
        ):
            if srv is not None:
                srv.should_exit = True
            if task is not None:
                try:
                    await asyncio.wait_for(task, timeout=5.0)
                except asyncio.TimeoutError:
                    task.cancel()
        self._http_server = None
        self._https_server = None
        self._http_task = None
        self._https_task = None

    async def set_target_listeners(self, enabled: bool) -> None:
        """Start or stop HTTP/HTTPS target listeners to simulate connection outages."""
        async with self._lock:
            self.state.listeners_enabled = enabled
            if enabled:
                if self._http_task is None or self._http_task.done():
                    await self._start_http_listener()
                if self._https_task is None or self._https_task.done():
                    await self._start_https_listener()
                logger.info("Chaos target HTTP/HTTPS listeners enabled.")
            else:
                await self._stop_target_listeners()
                logger.info(
                    "Chaos target HTTP/HTTPS listeners stopped (outage simulation)."
                )

    async def reload_https_listener(self) -> None:
        """Restart HTTPS listener cleanly so newly issued test certs take effect."""
        async with self._lock:
            if not self.state.listeners_enabled:
                return
            if self._https_server is not None:
                self._https_server.should_exit = True
            if self._https_task is not None:
                try:
                    await asyncio.wait_for(self._https_task, timeout=5.0)
                except asyncio.TimeoutError:
                    self._https_task.cancel()
            await self._start_https_listener()
            logger.info(
                "Reloaded chaos target HTTPS listener with updated certificate."
            )

    async def run(self) -> None:
        """Boot target and control servers until terminated."""
        await self.set_target_listeners(True)
        ctrl_cfg = uvicorn.Config(
            self.control_app,
            host=self.host,
            port=self.control_port,
            log_level="info",
        )
        self._control_server = uvicorn.Server(ctrl_cfg)
        logger.info(
            "Chaos target serving HTTP:%d HTTPS:%d Control:%d",
            self.http_port,
            self.https_port,
            self.control_port,
        )
        try:
            await self._control_server.serve()
        finally:
            await self._stop_target_listeners()


def main() -> None:
    http_port = int(os.getenv("CHAOS_TARGET_HTTP_PORT", "8080"))
    https_port = int(os.getenv("CHAOS_TARGET_HTTPS_PORT", "8443"))
    control_port = int(os.getenv("CHAOS_TARGET_CONTROL_PORT", "8081"))
    runner = ChaosTargetRunner(
        http_port=http_port,
        https_port=https_port,
        control_port=control_port,
    )
    asyncio.run(runner.run())


if __name__ == "__main__":
    main()
