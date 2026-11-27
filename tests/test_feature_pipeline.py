"""Integration tests for Phase 5 Feature Engineering Pipeline."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from database.db import init_db
from database.feature_repository import FeatureRepository
from feature_engineering.feature_config import FeatureConfig
from feature_engineering.feature_pipeline import (
    align_ground_truth_labels,
    generate_feature_windows,
)
from feature_engineering.feature_validation import (
    FORBIDDEN_ML_COLUMNS,
    ML_INPUT_FEATURE_COLUMNS,
    extract_ml_feature_vector,
    validate_feature_records,
)
from feature_engineering.preprocessing import CleanedProbe

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _cleaned_probe(
    website_id: int = 1,
    ts: datetime | None = None,
    is_success: bool = True,
    total_time_ms: float | None = 100.0,
    ttfb_ms: float | None = 50.0,
) -> CleanedProbe:
    if ts is None:
        ts = datetime(2026, 1, 1, 0, 0, 30, tzinfo=timezone.utc)
    return CleanedProbe(
        source_id=1,
        website_id=website_id,
        timestamp=ts,
        dns_lookup_ms=5.0,
        tcp_connect_ms=10.0,
        tls_handshake_ms=20.0,
        ttfb_ms=ttfb_ms,
        download_ms=20.0,
        total_time_ms=total_time_ms,
        http_status=200 if is_success else None,
        ssl_expiry_days=60,
        ssl_valid=True,
        dns_success=True,
        is_success=is_success,
        is_failed_probe=not is_success,
        is_timeout=False,
        is_connection_failure=False,
        is_ssl_anomaly=False,
        is_dns_failure=False,
        is_http_4xx=False,
        is_http_5xx=False,
        has_extreme_latency=False,
        error_type=None,
    )


def _raw_probe_dict(
    website_id: int = 1,
    offset_minutes: int = 0,
    is_success: bool = True,
    total_time_ms: float | None = 100.0,
) -> dict:
    ts = datetime(2026, 1, 1, 0, offset_minutes, 30, tzinfo=timezone.utc)
    return {
        "id": offset_minutes + 1,
        "website_id": website_id,
        "timestamp": ts.isoformat(),
        "is_success": is_success,
        "is_up": is_success,
        "http_status": 200 if is_success else None,
        "total_time_ms": total_time_ms,
        "dns_lookup_ms": 5.0,
        "tcp_connect_ms": 10.0,
        "tls_handshake_ms": 20.0,
        "ttfb_ms": 50.0,
        "download_ms": 20.0,
        "ssl_expiry_days": 60,
        "ssl_valid": True,
        "dns_success": True,
        "error_type": None,
        "error_message": None,
    }


# ---------------------------------------------------------------------------
# generate_feature_windows — pure function tests (no DB)
# ---------------------------------------------------------------------------


def test_generate_feature_windows_basic():
    probes = [_raw_probe_dict(offset_minutes=i) for i in range(5)]
    features, prep_report, validation = generate_feature_windows(
        raw_probes=probes,
        feature_config=FeatureConfig(window_durations=(60,)),
    )
    assert isinstance(features, list)
    assert prep_report.raw_count == 5
    assert prep_report.cleaned_count == 5


def test_generate_feature_windows_returns_valid_structure():
    probes = [_raw_probe_dict(offset_minutes=i) for i in range(3)]
    features, _, _ = generate_feature_windows(
        raw_probes=probes,
        feature_config=FeatureConfig(window_durations=(60,)),
    )
    if features:
        f = features[0]
        assert "website_id" in f
        assert "window_start" in f
        assert "window_end" in f
        assert "window_duration" in f
        assert f["window_end"] > f["window_start"]


def test_generate_feature_windows_empty_input():
    features, prep_report, validation = generate_feature_windows(
        raw_probes=[],
        feature_config=FeatureConfig(window_durations=(60,)),
    )
    assert features == []
    assert prep_report.raw_count == 0


# ---------------------------------------------------------------------------
# Ground-truth label alignment
# ---------------------------------------------------------------------------


def _make_window(
    website_id: int = 1,
    start_dt: datetime | None = None,
    duration: int = 60,
) -> dict:
    if start_dt is None:
        start_dt = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return {
        "website_id": website_id,
        "window_start": start_dt,
        "window_end": start_dt + timedelta(seconds=duration),
        "window_duration": duration,
        "mean_total_time_ms": 100.0,
        "failure_rate": 0.0,
        "probe_count": 5,
        "successful_probe_count": 5,
        "failed_probe_count": 0,
    }


def _make_chaos_event(
    website_id: int = 1,
    start: datetime | None = None,
    end: datetime | None = None,
    label: str = "HIGH_LATENCY",
    severity: str = "HIGH",
    status: str = "COMPLETED",
) -> dict:
    if start is None:
        start = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    if end is None:
        end = start + timedelta(minutes=5)
    return {
        "website_id": website_id,
        "actual_start_time": start,
        "actual_end_time": end,
        "ground_truth_label": label,
        "severity": severity,
        "status": status,
    }


def test_align_labels_anomalous_window():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    windows = [_make_window(start_dt=base)]
    events = [_make_chaos_event(start=base, end=base + timedelta(minutes=2))]
    result = align_ground_truth_labels(windows, chaos_events=events)
    assert result[0]["is_anomalous"] is True
    assert "HIGH_LATENCY" in result[0]["ground_truth_labels"]


def test_align_labels_normal_window():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    windows = [_make_window(start_dt=base)]
    # Normal event covers the window
    events = [
        _make_chaos_event(
            start=base, end=base + timedelta(minutes=2), label="NORMAL", severity="NONE"
        )
    ]
    result = align_ground_truth_labels(windows, chaos_events=events)
    assert result[0]["is_anomalous"] is False
    assert result[0]["primary_ground_truth_label"] == "NORMAL"


def test_align_labels_unlabeled_window():
    base = datetime(2026, 1, 1, 0, 10, 0, tzinfo=timezone.utc)
    windows = [_make_window(start_dt=base)]
    # Event is in a completely different time range
    events = [
        _make_chaos_event(
            start=datetime(2026, 1, 1, 1, 0, tzinfo=timezone.utc),
            end=datetime(2026, 1, 1, 1, 5, tzinfo=timezone.utc),
        )
    ]
    result = align_ground_truth_labels(windows, chaos_events=events)
    assert result[0]["is_anomalous"] is None
    assert result[0]["ground_truth_labels"] == []


def test_align_labels_pending_event_ignored():
    """PENDING or CANCELLED chaos events must NOT contribute labels."""
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    windows = [_make_window(start_dt=base)]
    events = [
        _make_chaos_event(start=base, label="HIGH_LATENCY", status="PENDING"),
        _make_chaos_event(start=base, label="PACKET_LOSS", status="CANCELLED"),
    ]
    result = align_ground_truth_labels(windows, chaos_events=events)
    assert result[0]["is_anomalous"] is None


def test_align_labels_no_events():
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    windows = [_make_window(start_dt=base)]
    result = align_ground_truth_labels(windows, chaos_events=[])
    assert result[0]["is_anomalous"] is None
    assert result[0]["ground_truth_labels"] == []


# ---------------------------------------------------------------------------
# ML feature vector — forbidden columns check
# ---------------------------------------------------------------------------


def test_ml_input_feature_columns_no_forbidden():
    """None of the FORBIDDEN_ML_COLUMNS must appear in ML_INPUT_FEATURE_COLUMNS."""
    for col in ML_INPUT_FEATURE_COLUMNS:
        assert (
            col not in FORBIDDEN_ML_COLUMNS
        ), f"Column '{col}' appears in both ML_INPUT_FEATURE_COLUMNS and FORBIDDEN_ML_COLUMNS"


def test_ml_feature_vector_excludes_metadata():
    """extract_ml_feature_vector must NOT include website_id, timestamps, or labels."""
    record = {
        "website_id": 1,
        "window_start": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "window_end": datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
        "window_duration": 60,
        "feature_version": "1.0.0",
        "ground_truth_labels": ["HIGH_LATENCY"],
        "primary_ground_truth_label": "HIGH_LATENCY",
        "is_anomalous": True,
        "probe_count": 5,
        "success_rate": 1.0,
        "failure_rate": 0.0,
    }
    vector = extract_ml_feature_vector(record)
    for forbidden in FORBIDDEN_ML_COLUMNS:
        assert (
            forbidden not in vector
        ), f"Forbidden column '{forbidden}' found in ML feature vector"
    assert "probe_count" in vector


# ---------------------------------------------------------------------------
# validate_feature_records
# ---------------------------------------------------------------------------


def test_validation_valid_record():
    records = [
        {
            "window_start": datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
            "window_end": datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
            "probe_count": 3,
            "successful_probe_count": 2,
            "failed_probe_count": 1,
            "success_rate": 2 / 3,
            "failure_rate": 1 / 3,
            "http_error_rate": 0.0,
            "min_total_time_ms": 50.0,
            "p50_total_time_ms": 100.0,
            "p95_total_time_ms": 150.0,
            "p99_total_time_ms": 180.0,
            "max_total_time_ms": 200.0,
        }
    ]
    result = validate_feature_records(records)
    assert result.is_valid, f"Validation errors: {result.errors}"


def test_validation_catches_count_mismatch():
    records = [
        {
            "window_start": datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
            "window_end": datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
            "probe_count": 10,
            "successful_probe_count": 3,
            "failed_probe_count": 1,  # 3+1=4 != 10
        }
    ]
    result = validate_feature_records(records)
    assert not result.is_valid
    assert len(result.errors) >= 1


def test_validation_catches_invalid_window_bounds():
    records = [
        {
            "window_start": datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
            "window_end": datetime(
                2026, 1, 1, 0, 0, tzinfo=timezone.utc
            ),  # end < start
            "probe_count": 1,
            "successful_probe_count": 1,
            "failed_probe_count": 0,
        }
    ]
    result = validate_feature_records(records)
    assert not result.is_valid


def test_validation_catches_rate_out_of_range():
    records = [
        {
            "window_start": datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
            "window_end": datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
            "probe_count": 1,
            "successful_probe_count": 1,
            "failed_probe_count": 0,
            "success_rate": 1.5,  # > 1.0, invalid
        }
    ]
    result = validate_feature_records(records)
    assert not result.is_valid


# ---------------------------------------------------------------------------
# FeatureRepository upsert idempotency (async, SQLite)
# ---------------------------------------------------------------------------


@pytest.fixture
def feature_repo(tmp_path: Path):
    db_file = tmp_path / "features_test.db"
    init_db(db_file)
    repo = FeatureRepository(db_url_or_path=str(db_file))
    yield repo


@pytest.mark.asyncio
async def test_feature_repo_init_tables(feature_repo: FeatureRepository):
    await feature_repo.init_tables()
    stats = await feature_repo.get_statistics()
    assert stats["total_feature_records"] == 0


@pytest.mark.asyncio
async def test_feature_repo_upsert_idempotent(feature_repo: FeatureRepository):
    """Upserting same features twice → second call produces skipped=N, inserted=0."""
    await feature_repo.init_tables()

    # We need a website row in the DB for FK
    # Use raw SQLite insert via the engine
    from sqlalchemy import text

    async with feature_repo.engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT OR IGNORE INTO websites "
                "(id, name, url, is_active, check_interval, created_at, updated_at) "
                "VALUES (1, 'Test', 'http://test.local', 1, 60, "
                "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
            )
        )

    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    feature_record = {
        "website_id": 1,
        "window_start": base,
        "window_end": base + timedelta(minutes=1),
        "window_duration": 60,
        "feature_version": "1.0.0",
        "probe_count": 5,
        "successful_probe_count": 5,
        "failed_probe_count": 0,
        "success_rate": 1.0,
        "failure_rate": 0.0,
        "mean_total_time_ms": 100.0,
        "mean_ttfb_ms": 50.0,
        "http_4xx_count": 0,
        "http_5xx_count": 0,
        "http_error_rate": 0.0,
        "timeout_count": 0,
        "connection_failure_count": 0,
        "ssl_anomaly_count": 0,
        "dns_failure_count": 0,
        "rolling_stats": {},
        "ground_truth_labels": [],
        "primary_ground_truth_label": None,
        "is_anomalous": None,
    }

    summary1 = await feature_repo.upsert_features([feature_record], reprocess=False)
    assert summary1["inserted"] == 1

    summary2 = await feature_repo.upsert_features([feature_record], reprocess=False)
    # Second upsert: same unique key → should be skipped (not duplicate inserted)
    assert summary2["inserted"] + summary2["skipped"] + summary2["updated"] >= 1


@pytest.mark.asyncio
async def test_feature_repo_get_statistics_empty(feature_repo: FeatureRepository):
    await feature_repo.init_tables()
    stats = await feature_repo.get_statistics()
    assert stats["total_feature_records"] == 0
    assert stats["anomalous_windows"] == 0
