"""N-of-M Confirmation Engine for False-Positive Reduction (Phase 8)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Sequence

from alerting.config import AlertingConfig
from anomaly_detection.utils import ensure_utc


@dataclass
class ConfirmationResult:
    """Outcome of confirming an anomaly trigger across completed windows."""

    confirmed: bool
    mode: str
    required_n: int
    window_m: int
    positive_count: int
    available_count: int
    agreeing_detectors: int
    contributing_observations: list[dict[str, Any]]
    reason: str


class ConfirmationEngine:
    """Evaluates single, N-of-M, consecutive, and detector-agreement confirmations.

    Rules:
    - Uses ONLY completed monitoring windows (window_end <= now_utc).
    - Never treats missing windows as normal observations.
    - Handles insufficient observations safely without false confirmation.
    """

    def __init__(self, config: AlertingConfig | None = None) -> None:
        self.config = config or AlertingConfig()

    def evaluate(
        self,
        current_detection: dict[str, Any],
        recent_completed_detections: Sequence[dict[str, Any]],
        same_window_detections: Sequence[dict[str, Any]] | None = None,
        severity: str = "MEDIUM",
        mode_override: str | None = None,
        n_override: int | None = None,
        m_override: int | None = None,
        now_utc: datetime | None = None,
    ) -> ConfirmationResult:
        """Determine if `current_detection` is confirmed under the active policy."""
        cfg = self.config
        ref_now = ensure_utc(now_utc or datetime.now(timezone.utc))
        mode = (mode_override or cfg.confirmation_mode).lower()

        curr_end = ensure_utc(current_detection["window_end"])
        if curr_end > ref_now:
            return ConfirmationResult(
                confirmed=False,
                mode=mode,
                required_n=1,
                window_m=1,
                positive_count=0,
                available_count=0,
                agreeing_detectors=0,
                contributing_observations=[],
                reason="Current monitoring window is incomplete; skipping confirmation.",
            )

        sev_n, sev_m = cfg.severity_confirmation_overrides.get(
            severity.upper(), (cfg.confirmation_n, cfg.confirmation_m)
        )
        req_n = n_override if n_override is not None else sev_n
        win_m = m_override if m_override is not None else sev_m

        # Filter to completed windows for same website & method up to current window
        curr_start = ensure_utc(current_detection["window_start"])
        curr_method = current_detection.get("detection_method")
        curr_site = int(current_detection["website_id"])

        completed_history = [
            d
            for d in recent_completed_detections
            if int(d["website_id"]) == curr_site
            and d.get("detection_method") == curr_method
            and ensure_utc(d["window_end"]) <= ref_now
            and ensure_utc(d["window_start"]) <= curr_start
        ]
        # Deduplicate by window_start, keep chronological order
        by_ws: dict[datetime, dict[str, Any]] = {}
        for d in completed_history:
            by_ws[ensure_utc(d["window_start"])] = d
        by_ws[curr_start] = current_detection

        ordered = [by_ws[k] for k in sorted(by_ws.keys())]
        recent_m = ordered[-win_m:]

        # Count agreeing distinct detectors on the current window
        agreeing = {
            str(d.get("detection_method"))
            for d in (same_window_detections or [current_detection])
            if bool(d.get("is_anomaly"))
        }
        agree_count = max(
            1 if current_detection.get("is_anomaly") else 0, len(agreeing)
        )

        if mode == "single":
            is_pos = bool(current_detection.get("is_anomaly"))
            contrib = [self._obs_ref(current_detection)] if is_pos else []
            return ConfirmationResult(
                confirmed=is_pos,
                mode=mode,
                required_n=1,
                window_m=1,
                positive_count=1 if is_pos else 0,
                available_count=1,
                agreeing_detectors=agree_count,
                contributing_observations=contrib,
                reason=(
                    "Immediate single-detection confirmation."
                    if is_pos
                    else "Current detection is not anomalous."
                ),
            )

        if mode == "detector_agreement":
            min_agree = (
                n_override if n_override is not None else cfg.detector_agreement_min
            )
            confirmed = (
                bool(current_detection.get("is_anomaly")) and agree_count >= min_agree
            )
            contrib = [
                self._obs_ref(d)
                for d in (same_window_detections or [current_detection])
                if bool(d.get("is_anomaly"))
            ]
            return ConfirmationResult(
                confirmed=confirmed,
                mode=mode,
                required_n=min_agree,
                window_m=1,
                positive_count=agree_count,
                available_count=len(same_window_detections or [current_detection]),
                agreeing_detectors=agree_count,
                contributing_observations=contrib if confirmed else [],
                reason=(
                    f"Detector agreement {agree_count}/{min_agree} met."
                    if confirmed
                    else f"Detector agreement {agree_count}/{min_agree} not met."
                ),
            )

        if mode == "consecutive":
            if len(ordered) < req_n:
                return ConfirmationResult(
                    confirmed=False,
                    mode=mode,
                    required_n=req_n,
                    window_m=req_n,
                    positive_count=sum(1 for d in ordered if d.get("is_anomaly")),
                    available_count=len(ordered),
                    agreeing_detectors=agree_count,
                    contributing_observations=[],
                    reason=f"Insufficient completed windows ({len(ordered)} < {req_n}).",
                )
            tail = ordered[-req_n:]
            all_pos = all(bool(d.get("is_anomaly")) for d in tail)
            return ConfirmationResult(
                confirmed=all_pos,
                mode=mode,
                required_n=req_n,
                window_m=req_n,
                positive_count=sum(1 for d in tail if d.get("is_anomaly")),
                available_count=len(tail),
                agreeing_detectors=agree_count,
                contributing_observations=(
                    [self._obs_ref(d) for d in tail] if all_pos else []
                ),
                reason=(
                    f"Confirmed {req_n} consecutive anomalous windows."
                    if all_pos
                    else f"Did not reach {req_n} consecutive anomalous windows."
                ),
            )

        # Default: "n_of_m"
        if len(recent_m) < req_n:
            return ConfirmationResult(
                confirmed=False,
                mode="n_of_m",
                required_n=req_n,
                window_m=win_m,
                positive_count=sum(1 for d in recent_m if d.get("is_anomaly")),
                available_count=len(recent_m),
                agreeing_detectors=agree_count,
                contributing_observations=[],
                reason=f"Insufficient completed windows ({len(recent_m)} < {req_n}).",
            )

        positives = [d for d in recent_m if bool(d.get("is_anomaly"))]
        confirmed = (
            bool(current_detection.get("is_anomaly")) and len(positives) >= req_n
        )
        return ConfirmationResult(
            confirmed=confirmed,
            mode="n_of_m",
            required_n=req_n,
            window_m=win_m,
            positive_count=len(positives),
            available_count=len(recent_m),
            agreeing_detectors=agree_count,
            contributing_observations=(
                [self._obs_ref(d) for d in positives] if confirmed else []
            ),
            reason=(
                f"Confirmed {len(positives)}/{len(recent_m)} anomalous windows "
                f"(threshold {req_n}/{win_m})."
                if confirmed
                else f"Below N-of-M threshold ({len(positives)}/{len(recent_m)} < {req_n}/{win_m})."
            ),
        )

    @staticmethod
    def _obs_ref(d: dict[str, Any]) -> dict[str, Any]:
        return {
            "anomaly_detection_id": d.get("id"),
            "window_start": str(d.get("window_start")),
            "detection_method": d.get("detection_method"),
            "anomaly_score": d.get("anomaly_score"),
            "severity": d.get("severity"),
        }
