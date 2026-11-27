"""Predefined Reusable Chaos Engineering Experiment Scenarios (Phase 4)."""

from __future__ import annotations

from typing import Any


def scenario_normal_baseline(duration_seconds: float = 180.0) -> dict[str, Any]:
    """Scenario 1: Collect clean healthy baseline metrics with zero injected faults."""
    return {
        "scenario_name": "normal_baseline",
        "name": "Scenario 1: Normal Baseline",
        "description": "Healthy controlled test service baseline without injected faults.",
        "faults": [
            {
                "fault_type": "baseline_normal",
                "duration_seconds": duration_seconds,
                "ground_truth_label": "NORMAL",
                "severity": "NONE",
                "fault_parameters": {"mode": "normal"},
            }
        ],
    }


def scenario_latency_spike(
    latency_ms: float = 2000.0,
    duration_seconds: float = 180.0,
    latency_mode: str = "fixed",
    min_latency_ms: float | None = None,
    max_latency_ms: float | None = None,
) -> dict[str, Any]:
    """Scenario 2: Sudden artificial response latency spike followed by recovery."""
    params: dict[str, Any] = {
        "latency_mode": latency_mode,
        "fixed_latency_ms": latency_ms,
    }
    if latency_mode == "random":
        params["min_latency_ms"] = (
            min_latency_ms if min_latency_ms is not None else latency_ms * 0.75
        )
        params["max_latency_ms"] = (
            max_latency_ms if max_latency_ms is not None else latency_ms * 1.25
        )

    return {
        "scenario_name": "latency_spike",
        "name": "Scenario 2: Latency Spike",
        "description": f"Injects {latency_ms}ms {latency_mode} latency for {duration_seconds}s.",
        "faults": [
            {
                "fault_type": "latency",
                "duration_seconds": duration_seconds,
                "ground_truth_label": "HIGH_LATENCY",
                "severity": "HIGH",
                "fault_parameters": params,
            }
        ],
    }


def scenario_http_error_burst(
    http_status: int = 503,
    error_rate: float = 1.0,
    burst_count: int = 0,
    duration_seconds: float = 120.0,
) -> dict[str, Any]:
    """Scenario 3: Inject HTTP 500/502/503 responses before restoring HTTP 200."""
    return {
        "scenario_name": "http_error_burst",
        "name": f"Scenario 3: HTTP {http_status} Error Burst",
        "description": (
            f"Injects HTTP {http_status} (rate={error_rate}, burst={burst_count}) "
            f"for {duration_seconds}s."
        ),
        "faults": [
            {
                "fault_type": "http_error",
                "duration_seconds": duration_seconds,
                "ground_truth_label": "HTTP_ERROR",
                "severity": "CRITICAL" if error_rate >= 0.8 else "HIGH",
                "fault_parameters": {
                    "http_error_status": http_status,
                    "error_rate": error_rate,
                    "burst_count": burst_count,
                },
            }
        ],
    }


def scenario_gradual_degradation(
    start_latency_ms: float = 150.0,
    target_latency_ms: float = 3000.0,
    duration_seconds: float = 300.0,
) -> dict[str, Any]:
    """Scenario 4: Gradually ramp latency up to target threshold then recover."""
    return {
        "scenario_name": "gradual_degradation",
        "name": "Scenario 4: Gradual Performance Degradation",
        "description": (
            f"Gradually ramps response latency from {start_latency_ms}ms to "
            f"{target_latency_ms}ms over {duration_seconds}s."
        ),
        "faults": [
            {
                "fault_type": "performance_degradation",
                "duration_seconds": duration_seconds,
                "ground_truth_label": "PERFORMANCE_DEGRADATION",
                "severity": "HIGH",
                "fault_parameters": {
                    "start_latency_ms": start_latency_ms,
                    "target_latency_ms": target_latency_ms,
                    "ramp_duration_seconds": duration_seconds,
                },
            }
        ],
    }


def scenario_connection_outage(
    duration_seconds: float = 60.0,
    method: str = "listener",
) -> dict[str, Any]:
    """Scenario 5: Controlled target outage interrupting TCP connections."""
    return {
        "scenario_name": "connection_outage",
        "name": "Scenario 5: Connection Outage",
        "description": f"Simulates connection outage via {method} for {duration_seconds}s.",
        "faults": [
            {
                "fault_type": "connection_failure",
                "duration_seconds": duration_seconds,
                "ground_truth_label": "CONNECTION_FAILURE",
                "severity": "CRITICAL",
                "fault_parameters": {"method": method},
            }
        ],
    }


def scenario_ssl_expiration(
    mode: str = "expired",
    days_until_expiry: int | None = None,
    duration_seconds: float = 120.0,
    self_signed: bool = False,
) -> dict[str, Any]:
    """Scenario 6: Swap controlled HTTPS endpoint certificate to expired or near-expiry."""
    return {
        "scenario_name": "ssl_expiration",
        "name": f"Scenario 6: SSL Certificate ({mode})",
        "description": f"Applies test-only '{mode}' SSL certificate for {duration_seconds}s.",
        "faults": [
            {
                "fault_type": "ssl_anomaly",
                "duration_seconds": duration_seconds,
                "ground_truth_label": "SSL_ANOMALY",
                "severity": "CRITICAL" if mode == "expired" else "MEDIUM",
                "fault_parameters": {
                    "mode": mode,
                    "days_until_expiry": days_until_expiry,
                    "self_signed": self_signed,
                },
            }
        ],
    }


def scenario_mixed_faults(step_duration_seconds: float = 60.0) -> dict[str, Any]:
    """Scenario 7: Sequential multi-fault campaign with distinct ground-truth windows."""
    return {
        "scenario_name": "mixed_faults",
        "name": "Scenario 7: Sequential Mixed Fault Campaign",
        "description": (
            "Runs baseline -> latency spike -> HTTP 503 burst -> gradual degradation "
            "-> connection outage with separate labels per interval."
        ),
        "faults": [
            {
                "fault_type": "baseline_normal",
                "duration_seconds": step_duration_seconds,
                "ground_truth_label": "NORMAL",
                "severity": "NONE",
                "fault_parameters": {"mode": "normal"},
            },
            {
                "fault_type": "latency",
                "duration_seconds": step_duration_seconds,
                "ground_truth_label": "HIGH_LATENCY",
                "severity": "HIGH",
                "fault_parameters": {
                    "latency_mode": "fixed",
                    "fixed_latency_ms": 2000.0,
                },
            },
            {
                "fault_type": "http_error",
                "duration_seconds": step_duration_seconds,
                "ground_truth_label": "HTTP_ERROR",
                "severity": "CRITICAL",
                "fault_parameters": {"http_error_status": 503, "error_rate": 1.0},
            },
            {
                "fault_type": "performance_degradation",
                "duration_seconds": step_duration_seconds,
                "ground_truth_label": "PERFORMANCE_DEGRADATION",
                "severity": "HIGH",
                "fault_parameters": {
                    "start_latency_ms": 150.0,
                    "target_latency_ms": 2500.0,
                    "ramp_duration_seconds": step_duration_seconds,
                },
            },
            {
                "fault_type": "connection_failure",
                "duration_seconds": max(5.0, step_duration_seconds * 0.5),
                "ground_truth_label": "CONNECTION_FAILURE",
                "severity": "CRITICAL",
                "fault_parameters": {"method": "listener"},
            },
        ],
    }


SCENARIO_BUILDERS = {
    "normal_baseline": scenario_normal_baseline,
    "latency_spike": scenario_latency_spike,
    "http_error_burst": scenario_http_error_burst,
    "gradual_degradation": scenario_gradual_degradation,
    "connection_outage": scenario_connection_outage,
    "ssl_expiration": scenario_ssl_expiration,
    "mixed_faults": scenario_mixed_faults,
}


def build_predefined_scenario(name: str, **kwargs: Any) -> dict[str, Any]:
    """Instantiate a named scenario configuration with optional parameter overrides."""
    builder = SCENARIO_BUILDERS.get(name)
    if builder is None:
        available = ", ".join(sorted(SCENARIO_BUILDERS.keys()))
        raise ValueError(
            f"Unknown scenario '{name}'. Available scenarios: {available}."
        )
    return builder(**kwargs)


def list_predefined_scenarios() -> list[dict[str, str]]:
    """Return human-readable summary of all built-in chaos scenarios."""
    return [
        {
            "scenario_name": key,
            "description": (fn.__doc__ or "").strip(),
        }
        for key, fn in SCENARIO_BUILDERS.items()
    ]
