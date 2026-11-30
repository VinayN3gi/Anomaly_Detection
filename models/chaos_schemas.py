"""Pydantic Request and Response Schemas for Chaos Engineering APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

FaultType = Literal[
    "baseline_normal",
    "latency",
    "http_error",
    "performance_degradation",
    "connection_failure",
    "ssl_anomaly",
]

SeverityLevel = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


class FaultScenarioInput(BaseModel):
    """Configuration for a single fault step inside a chaos experiment."""

    fault_type: FaultType
    duration_seconds: float = Field(..., gt=0.0, le=86400.0)
    fault_parameters: dict[str, Any] = Field(default_factory=dict)
    ground_truth_label: str | None = None
    severity: SeverityLevel | None = None
    scheduled_start_time: datetime | None = None
    scheduled_end_time: datetime | None = None

    @model_validator(mode="after")
    def validate_fault_parameters(self) -> "FaultScenarioInput":
        params = self.fault_parameters or {}
        if self.fault_type == "http_error":
            status_code = int(params.get("http_error_status", 503))
            if not (500 <= status_code <= 599):
                raise ValueError(
                    "http_error fault requires http_error_status between 500 and 599."
                )
            rate = float(params.get("error_rate", 1.0))
            if not (0.0 <= rate <= 1.0):
                raise ValueError("error_rate must be between 0.0 and 1.0.")

        if self.fault_type == "latency":
            mode = params.get("latency_mode", "fixed")
            if mode not in ("fixed", "random"):
                raise ValueError(
                    "latency fault latency_mode must be 'fixed' or 'random'."
                )
            fixed_ms = float(params.get("fixed_latency_ms", 2000.0))
            if fixed_ms < 0 or fixed_ms > 30000:
                raise ValueError("fixed_latency_ms must be between 0 and 30000.")

        if self.fault_type == "performance_degradation":
            start_ms = float(params.get("start_latency_ms", 150.0))
            target_ms = float(params.get("target_latency_ms", 3000.0))
            if start_ms < 0 or target_ms < start_ms or target_ms > 30000:
                raise ValueError(
                    "performance_degradation requires "
                    "0 <= start_latency_ms <= target_latency_ms <= 30000."
                )

        if self.fault_type == "ssl_anomaly":
            mode = params.get("mode", "expired")
            if mode not in ("valid", "almost_expired", "expired"):
                raise ValueError(
                    "ssl_anomaly mode must be 'valid', 'almost_expired', or 'expired'."
                )

        return self


class ChaosExperimentCreate(BaseModel):
    """Request schema to create a chaos experiment from a named scenario or custom faults."""

    website_id: int = Field(..., ge=1)
    name: str | None = Field(None, min_length=1, max_length=255)
    description: str | None = None
    scenario_name: str | None = None
    scenario_overrides: dict[str, Any] = Field(default_factory=dict)
    faults: list[FaultScenarioInput] | None = None
    planned_start_time: datetime | None = None
    auto_start: bool = False

    @model_validator(mode="after")
    def validate_source(self) -> "ChaosExperimentCreate":
        if not self.scenario_name and not self.faults:
            raise ValueError(
                "Provide either 'scenario_name' (predefined) or non-empty 'faults'."
            )
        return self


class ChaosEventResponse(BaseModel):
    """Response schema representing a single fault event and ground-truth record."""

    id: int
    fault_uuid: str
    experiment_id: int
    website_id: int
    target_url: str
    fault_type: str
    fault_parameters: dict[str, Any]
    sequence_order: int
    scheduled_start_time: str | None
    scheduled_end_time: str | None
    actual_start_time: str | None
    actual_end_time: str | None
    status: str
    ground_truth_label: str
    severity: str
    error_message: str | None = None
    created_at: str | None


class ChaosExperimentResponse(BaseModel):
    """Response schema for a chaos experiment with child fault events."""

    id: int
    name: str
    description: str | None
    website_id: int
    target_url: str
    scenario_name: str | None
    status: str
    created_at: str | None
    planned_start_time: str | None
    planned_end_time: str | None
    actual_start_time: str | None
    actual_end_time: str | None
    error_message: str | None = None
    events: list[ChaosEventResponse] = Field(default_factory=list)


class ProbeClassificationResponse(BaseModel):
    """Ground-truth label evaluation for a specific probe timestamp."""

    website_id: int
    timestamp: str
    is_anomalous: bool
    ground_truth_label: str
    severity: str
    fault_type: str | None = None
    event_id: int | None = None
    fault_uuid: str | None = None
    experiment_id: int | None = None
