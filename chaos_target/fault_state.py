"""Runtime Fault Configuration and State Controller for the Controlled Test Website."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import random
from typing import Any, Literal

from pydantic import BaseModel, Field

LatencyMode = Literal["none", "fixed", "random", "gradual"]


class FaultConfig(BaseModel):
    """Controlled fault behavior applied by the test website endpoints."""

    # Latency settings
    latency_mode: LatencyMode = "none"
    fixed_latency_ms: float = Field(0.0, ge=0.0, le=30000.0)
    min_latency_ms: float = Field(0.0, ge=0.0, le=30000.0)
    max_latency_ms: float = Field(0.0, ge=0.0, le=30000.0)

    # Gradual degradation settings
    start_latency_ms: float = Field(150.0, ge=0.0, le=30000.0)
    target_latency_ms: float = Field(3000.0, ge=0.0, le=30000.0)
    ramp_duration_seconds: float = Field(300.0, gt=0.0, le=86400.0)

    # HTTP 5xx injection settings
    http_error_status: int | None = Field(None, ge=500, le=599)
    error_rate: float = Field(0.0, ge=0.0, le=1.0)
    burst_count: int = Field(0, ge=0, le=1000)

    # Connection failure settings
    connection_drop: bool = False

    # Metadata tracking
    active_fault_id: str | None = None
    experiment_id: int | None = None


@dataclass
class ChaosTargetState:
    """In-memory runtime fault controller for chaos_target endpoints."""

    config: FaultConfig = field(default_factory=FaultConfig)
    fault_started_at: datetime | None = None
    request_counter: int = 0
    remaining_burst_errors: int = 0
    rng: random.Random = field(default_factory=lambda: random.Random(42))
    listeners_enabled: bool = True

    def apply_fault(self, new_config: FaultConfig) -> dict[str, Any]:
        """Activate a fault configuration atomically."""
        self.config = new_config
        self.fault_started_at = datetime.now(timezone.utc)
        self.request_counter = 0
        self.remaining_burst_errors = new_config.burst_count
        return self.status_dict()

    def reset(self) -> dict[str, Any]:
        """Restore test website to healthy baseline behavior."""
        self.config = FaultConfig()
        self.fault_started_at = None
        self.request_counter = 0
        self.remaining_burst_errors = 0
        self.listeners_enabled = True
        return self.status_dict()

    def compute_delay_seconds(self, now: datetime | None = None) -> float:
        """Compute delay in seconds for the current request based on active config."""
        cfg = self.config
        if cfg.latency_mode == "none":
            return 0.0

        if cfg.latency_mode == "fixed":
            return max(0.0, cfg.fixed_latency_ms) / 1000.0

        if cfg.latency_mode == "random":
            lo = min(cfg.min_latency_ms, cfg.max_latency_ms)
            hi = max(cfg.min_latency_ms, cfg.max_latency_ms)
            return max(0.0, self.rng.uniform(lo, hi)) / 1000.0

        if cfg.latency_mode == "gradual":
            current = now or datetime.now(timezone.utc)
            started = self.fault_started_at or current
            elapsed_sec = max(0.0, (current - started).total_seconds())
            progress = min(1.0, elapsed_sec / max(0.001, cfg.ramp_duration_seconds))
            latency_ms = cfg.start_latency_ms + progress * (
                cfg.target_latency_ms - cfg.start_latency_ms
            )
            return max(0.0, latency_ms) / 1000.0

        return 0.0

    def should_return_http_error(self) -> int | None:
        """Determine whether this request should fail with an injected HTTP 5xx code."""
        self.request_counter += 1
        cfg = self.config
        status_code = cfg.http_error_status
        if status_code is None:
            return None

        if self.remaining_burst_errors > 0:
            self.remaining_burst_errors -= 1
            return status_code

        if cfg.error_rate >= 1.0:
            return status_code
        if cfg.error_rate <= 0.0:
            return None

        if self.rng.random() < cfg.error_rate:
            return status_code
        return None

    def status_dict(self) -> dict[str, Any]:
        """Serialize current fault state."""
        return {
            "listeners_enabled": self.listeners_enabled,
            "fault_started_at": (
                self.fault_started_at.isoformat() if self.fault_started_at else None
            ),
            "request_counter": self.request_counter,
            "remaining_burst_errors": self.remaining_burst_errors,
            "config": self.config.model_dump(),
        }
