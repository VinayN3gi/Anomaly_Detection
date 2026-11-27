"""Feature Engineering Pipeline Orchestrator and Ground-Truth Alignment (Phase 5)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import time
from typing import Any, Iterable

from database.chaos_repository import _ensure_utc
from database.feature_repository import FeatureRepository
from feature_engineering.aggregation import (
    aggregate_time_windows,
    floor_timestamp_to_window,
)
from feature_engineering.feature_config import FeatureConfig
from feature_engineering.feature_validation import (
    ValidationResult,
    extract_ml_feature_vector,
    validate_feature_records,
)
from feature_engineering.preprocessing import PreprocessingReport, preprocess_raw_probes
from feature_engineering.rolling_features import (
    compute_rolling_and_degradation_features,
)
from feature_engineering.statistical_features import compute_statistical_features
from feature_engineering.transformation import apply_transformations

logger = logging.getLogger("aiops.feature_engineering.pipeline")

SEVERITY_RANK: dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _to_event_dict(ev: Any) -> dict[str, Any]:
    if isinstance(ev, dict):
        return dict(ev)
    if hasattr(ev, "to_dict"):
        return dict(ev.to_dict())
    raise TypeError(f"Unsupported chaos event type: {type(ev)!r}")


def align_ground_truth_labels(
    windows: list[dict[str, Any]],
    chaos_events: Iterable[Any] | None = None,
) -> list[dict[str, Any]]:
    """Align executed Phase 4 ground-truth fault intervals onto aggregated windows.

    Rules:
    - Uses actual_start_time and actual_end_time (never planned experiment duration).
    - Preserves multiple overlapping fault labels chronologically.
    - Leaves unknown/unlabeled historical periods unlabeled (empty list, None, None).
    - Stores labels strictly as separate metadata; never injects into ML inputs.
    """
    parsed_events: list[dict[str, Any]] = []
    for raw_ev in chaos_events or []:
        ev = _to_event_dict(raw_ev)
        status = str(ev.get("status", "")).upper()
        if status not in {"RUNNING", "COMPLETED", "FAILED"}:
            continue
        raw_start = ev.get("actual_start_time")
        if raw_start is None:
            continue
        start_dt = _ensure_utc(raw_start)
        raw_end = ev.get("actual_end_time")
        end_dt = _ensure_utc(raw_end) if raw_end is not None else None
        parsed_events.append(
            {
                "website_id": ev.get("website_id"),
                "start": start_dt,
                "end": end_dt,
                "label": ev.get("ground_truth_label") or "UNKNOWN",
                "severity": str(ev.get("severity") or "MEDIUM").upper(),
            }
        )

    parsed_events.sort(key=lambda e: e["start"])

    for row in windows:
        win_site = row["website_id"]
        win_start = _ensure_utc(row["window_start"])
        win_end = _ensure_utc(row["window_end"])

        overlapping = [
            ev
            for ev in parsed_events
            if ev["website_id"] == win_site
            and ev["start"] < win_end
            and (ev["end"] is None or ev["end"] > win_start)
        ]

        if not overlapping:
            row["ground_truth_labels"] = []
            row["primary_ground_truth_label"] = None
            row["is_anomalous"] = None
            continue

        anomalous_events = [ev for ev in overlapping if ev["label"] != "NORMAL"]
        if anomalous_events:
            seen_labels: list[str] = []
            for ev in anomalous_events:
                if ev["label"] not in seen_labels:
                    seen_labels.append(ev["label"])
            highest = max(
                anomalous_events,
                key=lambda e: SEVERITY_RANK.get(e["severity"], 2),
            )
            row["ground_truth_labels"] = seen_labels
            row["primary_ground_truth_label"] = highest["label"]
            row["is_anomalous"] = True
        else:
            row["ground_truth_labels"] = ["NORMAL"]
            row["primary_ground_truth_label"] = "NORMAL"
            row["is_anomalous"] = False

    return windows


def generate_feature_windows(
    raw_probes: Iterable[Any],
    chaos_events: Iterable[Any] | None = None,
    feature_config: FeatureConfig | None = None,
    window_durations: tuple[int, ...] | None = None,
    closed_before: datetime | None = None,
    persist_from: datetime | None = None,
) -> tuple[list[dict[str, Any]], PreprocessingReport, ValidationResult]:
    """Execute pure, deterministic feature engineering from raw telemetry records."""
    cfg = feature_config or FeatureConfig()
    durations = window_durations or cfg.window_durations

    cleaned_probes, prep_report = preprocess_raw_probes(raw_probes, feature_config=cfg)
    all_windows: list[dict[str, Any]] = []

    for dur in durations:
        win_rows = aggregate_time_windows(
            cleaned_probes,
            window_duration=dur,
            feature_config=cfg,
            closed_before=closed_before,
        )
        win_rows = compute_rolling_and_degradation_features(
            win_rows, feature_config=cfg
        )
        win_rows = compute_statistical_features(win_rows, feature_config=cfg)
        win_rows = apply_transformations(win_rows)
        win_rows = align_ground_truth_labels(win_rows, chaos_events=chaos_events)

        if persist_from is not None:
            min_win_start = floor_timestamp_to_window(_ensure_utc(persist_from), dur)
            win_rows = [r for r in win_rows if r["window_start"] >= min_win_start]

        for row in win_rows:
            row.pop("_trailing_failed_probes", None)
            row.pop("_all_probes_failed", None)

        all_windows.extend(win_rows)

    validation = validate_feature_records(all_windows)
    return all_windows, prep_report, validation


class FeaturePipeline:
    """Reusable async service for computing, persisting, and retrieving ML features."""

    def __init__(
        self,
        repository: FeatureRepository | None = None,
        feature_config: FeatureConfig | None = None,
    ) -> None:
        self.repository = repository or FeatureRepository()
        self.feature_config = feature_config or FeatureConfig()

    async def process_website(
        self,
        website_id: int,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        window_durations: tuple[int, ...] | None = None,
        reprocess: bool = False,
        only_closed_windows: bool = True,
    ) -> dict[str, Any]:
        """Process or reprocess monitoring telemetry into engineered features for a website."""
        t0 = time.perf_counter()
        await self.repository.get_website_or_raise(website_id)

        durations = window_durations or self.feature_config.window_durations
        norm_start = _ensure_utc(start_time) if start_time is not None else None
        norm_end = _ensure_utc(end_time) if end_time is not None else None
        closed_before = (
            norm_end
            if norm_end is not None
            else (datetime.now(timezone.utc) if only_closed_windows else None)
        )

        # Fetch causal lookback history so rolling baselines at norm_start stay accurate
        query_start = (
            norm_start - timedelta(seconds=self.feature_config.max_rolling_horizon)
            if norm_start is not None
            else None
        )

        raw_probes = await self.repository.fetch_raw_probes_in_range(
            website_id=website_id,
            start_time=query_start,
            end_time=norm_end,
        )
        chaos_events = await self.repository.fetch_chaos_events_in_range(
            website_id=website_id,
            start_time=norm_start,
            end_time=norm_end,
        )

        features, prep_report, validation = generate_feature_windows(
            raw_probes=raw_probes,
            chaos_events=chaos_events,
            feature_config=self.feature_config,
            window_durations=durations,
            closed_before=closed_before,
            persist_from=norm_start,
        )

        if not validation.is_valid:
            raise ValueError(
                f"Generated feature validation failed for website {website_id}: "
                + "; ".join(validation.errors[:5])
            )

        if reprocess:
            await self.repository.delete_features_in_range(
                website_id=website_id,
                start_time=norm_start,
                end_time=norm_end,
                feature_version=self.feature_config.feature_version,
            )

        persist_summary = await self.repository.upsert_features(
            features, reprocess=reprocess
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        logger.info(
            "Feature pipeline completed website=%d raw=%d cleaned=%d windows=%d "
            "inserted=%d updated=%d skipped=%d duration_ms=%.2f",
            website_id,
            prep_report.raw_count,
            prep_report.cleaned_count,
            len(features),
            persist_summary["inserted"],
            persist_summary["updated"],
            persist_summary["skipped"],
            duration_ms,
        )

        return {
            "website_id": website_id,
            "feature_version": self.feature_config.feature_version,
            "window_durations": list(durations),
            "raw_probes_read": prep_report.raw_count,
            "cleaned_probes": prep_report.cleaned_count,
            "duplicates_removed": prep_report.duplicate_count,
            "windows_computed": len(features),
            "inserted": persist_summary["inserted"],
            "updated": persist_summary["updated"],
            "skipped": persist_summary["skipped"],
            "duration_ms": duration_ms,
        }

    async def process_all_active_websites(
        self,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        window_durations: tuple[int, ...] | None = None,
        reprocess: bool = False,
        only_closed_windows: bool = True,
    ) -> dict[str, Any]:
        """Run feature engineering across all active registered websites."""
        t0 = time.perf_counter()
        sites = await self.repository.list_active_websites()
        results: list[dict[str, Any]] = []
        failures: list[dict[str, Any]] = []

        for site in sites:
            try:
                res = await self.process_website(
                    website_id=site.id,
                    start_time=start_time,
                    end_time=end_time,
                    window_durations=window_durations,
                    reprocess=reprocess,
                    only_closed_windows=only_closed_windows,
                )
                results.append(res)
            except Exception as exc:
                logger.exception(
                    "Feature processing failed for website %d (%s)", site.id, site.url
                )
                failures.append({"website_id": site.id, "error": str(exc)})

        return {
            "websites_processed": len(results),
            "websites_failed": len(failures),
            "total_windows_computed": sum(r["windows_computed"] for r in results),
            "total_inserted": sum(r["inserted"] for r in results),
            "total_updated": sum(r["updated"] for r in results),
            "total_skipped": sum(r["skipped"] for r in results),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "results": results,
            "failures": failures,
        }

    async def get_ml_dataset(
        self,
        website_id: int,
        window_duration: int = 60,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve ML-ready feature vectors separated cleanly from ground-truth labels."""
        rows = await self.repository.get_features_history(
            website_id=website_id,
            window_duration=window_duration,
            start_time=start_time,
            end_time=end_time,
            limit=5000,
        )
        dataset: list[dict[str, Any]] = []
        for row in rows:
            dataset.append(
                {
                    "features": extract_ml_feature_vector(row),
                    "metadata": {
                        "website_id": row.website_id,
                        "window_start": _ensure_utc(row.window_start).isoformat(),
                        "window_end": _ensure_utc(row.window_end).isoformat(),
                        "window_duration": row.window_duration,
                        "feature_version": row.feature_version,
                    },
                    "labels": {
                        "ground_truth_labels": row.ground_truth_labels or [],
                        "primary_ground_truth_label": row.primary_ground_truth_label,
                        "is_anomalous": row.is_anomalous,
                    },
                }
            )
        return dataset
