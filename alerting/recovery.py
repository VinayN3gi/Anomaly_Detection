"""Automatic Incident Recovery Detection (Phase 8)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence

from alerting.config import AlertingConfig
from anomaly_detection.utils import ensure_utc


@dataclass
class RecoveryCheckResult:
    """Outcome of evaluating whether an active incident has recovered."""

    recovered: bool
    healthy_probe_streak: int
    required_probes: int
    reason: str
    recovered_at: datetime | None = None


class RecoveryDetector:
    """Determines whether an active incident's underlying issue has genuinely resolved.

    Rules:
    - Never resolves an incident just because telemetry is missing.
    - Requires >= `recovery_consecutive_probes` consecutive healthy observations.
    - Checks category-specific recovery conditions (availability, performance, ssl, ml).
    - Requires no active anomalous confirmation on the latest completed window.
    """

    def __init__(self, config: AlertingConfig | None = None) -> None:
        self.config = config or AlertingConfig()

    def _is_probe_healthy_for_category(
        self,
        probe: dict[str, Any],
        alert_category: str,
    ) -> bool:
        if not bool(probe.get("is_up", probe.get("is_success", False))):
            return False

        http_status = probe.get("http_status_code") or probe.get("http_status")
        if http_status is not None and int(http_status) >= 500:
            return False

        if alert_category == "performance":
            lat = probe.get("response_time_ms") or probe.get("total_time_ms")
            if lat is not None and float(lat) > self.config.recovery_max_latency_ms:
                return False

        if alert_category == "ssl":
            ssl_valid = probe.get("ssl_valid")
            ssl_days = probe.get("ssl_days_remaining") or probe.get("ssl_expiry_days")
            if ssl_valid is False:
                return False
            if (
                ssl_days is not None
                and int(ssl_days) < self.config.recovery_min_ssl_expiry_days
            ):
                return False

        return True

    def check_recovery(
        self,
        incident: dict[str, Any],
        recent_probes: Sequence[dict[str, Any]],
        latest_anomalous_detections: Sequence[dict[str, Any]] | None = None,
        now_utc: datetime | None = None,
    ) -> RecoveryCheckResult:
        """Evaluate whether `incident` has recovered based on recent probes & detections."""
        req = self.config.recovery_consecutive_probes
        ref_now = ensure_utc(now_utc or datetime.now(timezone.utc))
        last_det = ensure_utc(incident["last_detected_at"])

        # Only consider probes recorded AFTER the incident's last detected anomaly
        post_probes = [
            p for p in recent_probes if ensure_utc(p["timestamp"]) >= last_det
        ]
        post_probes.sort(key=lambda p: ensure_utc(p["timestamp"]))

        if len(post_probes) < req:
            return RecoveryCheckResult(
                recovered=False,
                healthy_probe_streak=len(post_probes),
                required_probes=req,
                reason=(
                    f"Insufficient post-incident telemetry ({len(post_probes)} < {req}); "
                    "will not resolve on missing data."
                ),
            )

        # Ensure no active unrecovered anomaly after last_det
        active_post_anoms = [
            d
            for d in (latest_anomalous_detections or [])
            if bool(d.get("is_anomaly")) and ensure_utc(d["window_end"]) > last_det
        ]
        if active_post_anoms:
            return RecoveryCheckResult(
                recovered=False,
                healthy_probe_streak=0,
                required_probes=req,
                reason="Active anomaly detections still present after last incident update.",
            )

        # Count trailing consecutive healthy probes
        category = str(incident.get("alert_category") or "availability")
        streak = 0
        for probe in reversed(post_probes):
            if self._is_probe_healthy_for_category(probe, category):
                streak += 1
            else:
                break

        if streak >= req:
            return RecoveryCheckResult(
                recovered=True,
                healthy_probe_streak=streak,
                required_probes=req,
                reason=(
                    f"Recovered: {streak} consecutive healthy probes observed "
                    f"for category '{category}'."
                ),
                recovered_at=ref_now,
            )

        return RecoveryCheckResult(
            recovered=False,
            healthy_probe_streak=streak,
            required_probes=req,
            reason=f"Healthy streak {streak}/{req} below recovery threshold.",
        )
