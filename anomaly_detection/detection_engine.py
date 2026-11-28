"""Central Anomaly Detection Engine & Multi-Detector Combiner (Phase 6)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import time
from typing import Any, Sequence

from anomaly_detection.anomaly_repository import AnomalyRepository
from anomaly_detection.changepoint_detector import ChangePointDetector
from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.ewma_detector import EWMADetector
from anomaly_detection.isolation_forest import IsolationForestDetector
from anomaly_detection.model_manager import ModelManager
from anomaly_detection.seasonal_detector import STLSeasonalDetector
from anomaly_detection.threshold_detector import StaticThresholdDetector
from anomaly_detection.utils import (
    DetectorResult,
    classify_severity,
    ensure_utc,
    max_severity,
    safe_float,
    to_feature_dict,
)
from anomaly_detection.zscore_detector import RollingZScoreDetector
from feature_engineering.feature_validation import validate_feature_records

logger = logging.getLogger("aiops.anomaly_detection.engine")

# Independent detector families used for N-of-M confirmation so correlated
# metrics inside a single detector cannot artificially inflate agreement.
INDEPENDENT_DETECTOR_FAMILIES: dict[str, str] = {
    "static_threshold": "rule_threshold",
    "rolling_zscore": "statistical_zscore",
    "ewma": "statistical_ewma",
    "isolation_forest": "ml_isolation_forest",
    "stl_seasonal": "seasonal_stl",
    "changepoint": "structural_changepoint",
}


class AnomalyDetectionEngine:
    """Coordinates multiple anomaly detectors over Phase 5 feature windows."""

    def __init__(
        self,
        repository: AnomalyRepository | None = None,
        model_manager: ModelManager | None = None,
        config: AnomalyDetectionConfig | None = None,
    ) -> None:
        self.config = config or AnomalyDetectionConfig()
        self.repository = repository or AnomalyRepository()
        self.model_manager = model_manager or ModelManager(
            repository=self.repository, config=self.config
        )
        self.threshold_detector = StaticThresholdDetector(self.config)
        self.zscore_detector = RollingZScoreDetector(self.config)
        self.ewma_detector = EWMADetector(self.config)
        self.seasonal_detector = STLSeasonalDetector(self.config)
        self.changepoint_detector = ChangePointDetector(self.config)

    def combine_detector_results(
        self,
        current_record: Any,
        individual_results: list[DetectorResult],
        strategy: str | None = None,
    ) -> DetectorResult:
        """Combine independent detector outputs into a single operational verdict.

        Strategies:
        - "individual": delegates to primary ML model if available, else static threshold.
        - "any": flags if at least 1 independent detector flags an anomaly.
        - "n_of_m": flags if >= `confirmation_min_detectors` independent detector
          families flag an anomaly (or 1 detector flags CRITICAL impact).
        Note: Detector agreement is a confirmation heuristic, NOT a calibrated probability.
        """
        strat = (strategy or self.config.combination_strategy).lower()
        if strat not in ("individual", "any", "n_of_m"):
            raise ValueError(f"Unsupported combination strategy: {strat!r}")

        rec = to_feature_dict(current_record)
        active_results = [r for r in individual_results if r.status == "OK"]
        flagged_results = [r for r in active_results if r.is_anomaly]

        flagged_families = {
            INDEPENDENT_DETECTOR_FAMILIES.get(r.detection_method, r.detection_method)
            for r in flagged_results
        }
        agreement_count = len(flagged_families)

        if strat == "individual":
            if not active_results:
                return DetectorResult(
                    detection_method="combined_individual",
                    is_anomaly=False,
                    severity="NONE",
                    anomaly_score=None,
                    detected_metrics=[],
                    explanation="No active detector returned a valid evaluation.",
                    model_version="unavailable",
                    status="UNAVAILABLE",
                    detector_metadata={
                        "strategy": strat,
                        "agreement_count": 0,
                        "total_active_detectors": 0,
                    },
                )
            ml_res = next(
                (r for r in active_results if r.detection_method == "isolation_forest"),
                None,
            )
            chosen = ml_res or active_results[0]
            return DetectorResult(
                detection_method="combined_individual",
                is_anomaly=chosen.is_anomaly,
                severity=chosen.severity,
                anomaly_score=chosen.anomaly_score,
                detected_metrics=list(chosen.detected_metrics),
                explanation=chosen.explanation,
                model_version=chosen.model_version,
                status=chosen.status,
                detector_metadata={
                    "strategy": strat,
                    "primary_method": chosen.detection_method,
                    "agreement_count": agreement_count,
                    "total_active_detectors": len(active_results),
                },
            )

        min_required = 1 if strat == "any" else self.config.confirmation_min_detectors
        has_critical = any(r.severity == "CRITICAL" for r in flagged_results)
        is_anomaly = agreement_count >= min_required or (
            strat == "n_of_m" and has_critical
        )

        all_metrics: list[str] = []
        for r in flagged_results:
            for m in r.detected_metrics:
                if m not in all_metrics:
                    all_metrics.append(m)

        if is_anomaly:
            base_sev = max_severity([r.severity for r in flagged_results])
            impact_sev = classify_severity(
                is_anomaly=True,
                magnitude=float(agreement_count) * 1.5,
                failure_rate=safe_float(rec.get("failure_rate")),
                http_error_rate=safe_float(rec.get("http_error_rate")),
                ssl_expiry_days=(
                    int(rec["min_ssl_expiry_days"])
                    if rec.get("min_ssl_expiry_days") is not None
                    else None
                ),
                dns_failure_count=int(rec.get("dns_failure_count") or 0),
                independent_detector_count=agreement_count,
            )
            severity = max_severity([base_sev, impact_sev])
            methods_str = ", ".join(r.detection_method for r in flagged_results)
            top_expl = " ".join(r.explanation for r in flagged_results[:2])
            explanation = (
                f"[{agreement_count}/{len(active_results)} detectors agreed: {methods_str}] "
                f"{top_expl}"
            ).strip()
        else:
            severity = "NONE"
            if flagged_results:
                explanation = (
                    f"Single-detector signal ({flagged_results[0].detection_method}) "
                    f"below confirmation threshold ({agreement_count}/{min_required})."
                )
            else:
                explanation = "All active detectors report normal website behavior."

        ml_ver = next(
            (
                r.model_version
                for r in active_results
                if r.detection_method == "isolation_forest"
            ),
            "ensemble-v1",
        )
        return DetectorResult(
            detection_method=f"ensemble_{strat}",
            is_anomaly=is_anomaly,
            severity=severity,
            anomaly_score=float(agreement_count),
            detected_metrics=all_metrics,
            explanation=explanation,
            model_version=ml_ver,
            status="OK",
            detector_metadata={
                "strategy": strat,
                "agreement_count": agreement_count,
                "min_required_detectors": min_required,
                "total_active_detectors": len(active_results),
                "flagged_methods": [r.detection_method for r in flagged_results],
                "note": "Detector agreement count is NOT a calibrated probability.",
            },
        )

    def evaluate_window(
        self,
        current_record: Any,
        history_records: Sequence[Any] | None = None,
        isolation_forest: IsolationForestDetector | None = None,
        include_seasonal_and_changepoint: bool = True,
        strategy: str | None = None,
    ) -> tuple[DetectorResult, list[DetectorResult]]:
        """Run all applicable detectors on a single Phase 5 feature window."""
        rec = to_feature_dict(current_record)
        hist = list(history_records or [])

        individual: list[DetectorResult] = [
            self.threshold_detector.detect(rec),
            self.zscore_detector.detect(rec, hist),
            self.ewma_detector.detect(rec, hist),
        ]

        if isolation_forest is not None and isolation_forest.is_fitted:
            individual.append(isolation_forest.detect(rec))
        else:
            individual.append(
                DetectorResult(
                    detection_method="isolation_forest",
                    is_anomaly=False,
                    severity="NONE",
                    anomaly_score=None,
                    detected_metrics=[],
                    explanation="No trained Isolation Forest model available.",
                    model_version="unavailable",
                    status="UNAVAILABLE",
                )
            )

        if include_seasonal_and_changepoint:
            individual.append(self.seasonal_detector.detect(rec, hist))
            individual.append(
                self.changepoint_detector.detect(rec, hist, mode="online")
            )

        combined = self.combine_detector_results(rec, individual, strategy=strategy)
        return combined, individual

    async def detect_website(
        self,
        website_id: int,
        window_duration: int = 60,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        strategy: str | None = None,
        include_seasonal_and_changepoint: bool = True,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Run anomaly detection across Phase 5 feature windows for a website."""
        t0 = time.perf_counter()
        await self.repository.get_website_or_raise(website_id)

        # Fetch full chronological history up to end_time so causal rolling/STL/ruptures
        # have historical context, then evaluate windows in [start_time, end_time].
        all_features = await self.repository.fetch_features_for_detection(
            website_id=website_id,
            window_duration=window_duration,
            end_time=end_time,
            limit=5000,
        )
        if not all_features:
            return {
                "website_id": website_id,
                "windows_evaluated": 0,
                "anomalies_flagged": 0,
                "records_saved": 0,
                "records_skipped": 0,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        feature_dicts = [to_feature_dict(f) for f in all_features]
        validation = validate_feature_records(feature_dicts)
        if not validation.is_valid:
            raise ValueError(
                "Invalid Phase 5 feature records: " + "; ".join(validation.errors[:3])
            )

        iso_detector = await self.model_manager.load_active_detector(
            website_id=website_id
        )

        start_dt = ensure_utc(start_time) if start_time is not None else None
        now_utc = datetime.now(timezone.utc)
        records_to_save: list[dict[str, Any]] = []
        windows_evaluated = 0
        anomalies_flagged = 0

        for idx, curr in enumerate(feature_dicts):
            win_start = ensure_utc(curr["window_start"])
            if start_dt is not None and win_start < start_dt:
                continue

            # Strictly causal prior history: indices < idx
            prior_hist = feature_dicts[:idx]
            combined, individuals = self.evaluate_window(
                current_record=curr,
                history_records=prior_hist,
                isolation_forest=iso_detector,
                include_seasonal_and_changepoint=include_seasonal_and_changepoint,
                strategy=strategy,
            )
            windows_evaluated += 1
            if combined.is_anomaly:
                anomalies_flagged += 1

            # Persist combined verdict + all active (non-UNAVAILABLE) detector outputs
            for res in [combined] + [r for r in individuals if r.status == "OK"]:
                records_to_save.append(
                    res.to_persistence_dict(
                        website_id=website_id,
                        window_start=curr["window_start"],
                        window_end=curr["window_end"],
                        window_duration=curr["window_duration"],
                        detected_at=now_utc,
                    )
                )

        persist_summary = (
            await self.repository.save_detections_batch(records_to_save)
            if persist
            else {"saved": 0, "skipped": 0}
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "website_id": website_id,
            "windows_evaluated": windows_evaluated,
            "anomalies_flagged": anomalies_flagged,
            "records_saved": persist_summary["saved"],
            "records_skipped": persist_summary["skipped"],
            "duration_ms": duration_ms,
        }

    async def detect_all_active_websites(
        self,
        window_duration: int = 60,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        strategy: str | None = None,
        include_seasonal_and_changepoint: bool = True,
    ) -> dict[str, Any]:
        """Execute anomaly detection across all active monitored websites."""
        t0 = time.perf_counter()
        sites = await self.repository.list_active_websites()
        results: list[dict[str, Any]] = []
        for site in sites:
            res = await self.detect_website(
                website_id=site.id,
                window_duration=window_duration,
                start_time=start_time,
                end_time=end_time,
                strategy=strategy,
                include_seasonal_and_changepoint=include_seasonal_and_changepoint,
                persist=True,
            )
            results.append(res)

        return {
            "websites_evaluated": len(results),
            "windows_evaluated": sum(r["windows_evaluated"] for r in results),
            "anomalies_flagged": sum(r["anomalies_flagged"] for r in results),
            "records_saved": sum(r["records_saved"] for r in results),
            "records_skipped": sum(r["records_skipped"] for r in results),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "results": results,
        }
