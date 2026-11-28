"""Unit and integration tests for Isolation Forest, ModelManager, and ML leakage guards."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import random

import pytest

from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.isolation_forest import IsolationForestDetector
from anomaly_detection.model_manager import (
    InsufficientTrainingDataError,
    ModelManager,
)
from anomaly_detection.preprocessing import (
    DEFAULT_ISOLATION_FOREST_FEATURES,
    MLFeaturePreprocessor,
    chronological_train_eval_split,
    validate_ml_feature_columns,
)
from feature_engineering.feature_validation import FORBIDDEN_ML_COLUMNS


def _synthetic_feature_row(
    idx: int,
    website_id: int = 1,
    anomalous: bool = False,
    missing_optional: bool = False,
) -> dict:
    """Generate a synthetic feature row with deterministic per-idx variation.

    Normal rows form a continuous cluster around ~100 ms latency with realistic
    variance on every feature so StandardScaler learns non-zero std for all columns.
    Anomalous rows are extreme (~50x latency, high failure/error rates).
    """
    rng = random.Random(idx + 1000)
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    start = base + timedelta(minutes=idx)
    lat = (
        5000.0 + rng.uniform(0.0, 500.0)
        if anomalous
        else 100.0 + rng.uniform(-12.0, 12.0)
    )
    fail_r = 0.90 if anomalous else rng.uniform(0.0, 0.03)
    return {
        "website_id": website_id,
        "window_start": start,
        "window_end": start + timedelta(minutes=1),
        "window_duration": 60,
        "feature_version": "1.0.0",
        "mean_dns_lookup_ms": (
            None
            if missing_optional
            else (500.0 if anomalous else 6.0 + rng.uniform(-1.5, 1.5))
        ),
        "mean_tcp_connect_ms": (2000.0 if anomalous else 12.0 + rng.uniform(-2.0, 2.0)),
        "mean_tls_handshake_ms": (
            None
            if missing_optional
            else (1500.0 if anomalous else 22.0 + rng.uniform(-3.0, 3.0))
        ),
        "mean_ttfb_ms": lat * 0.6 + rng.uniform(-2.0, 2.0),
        "mean_total_time_ms": lat,
        "p95_total_time_ms": lat * 1.25 + rng.uniform(-3.0, 3.0),
        "std_total_time_ms": (500.0 if anomalous else 4.0 + rng.uniform(-1.0, 1.0)),
        "failure_rate": fail_r,
        "http_error_rate": (0.80 if anomalous else rng.uniform(0.0, 0.01)),
        "http_5xx_count": 20 if anomalous else rng.randint(0, 1),
        "http_4xx_count": rng.randint(0, 2),
        "timeout_count": 15 if anomalous else rng.randint(0, 1),
        "connection_failure_count": 10 if anomalous else rng.randint(0, 1),
        "min_ssl_expiry_days": 90 + rng.randint(-5, 5),
        "ssl_anomaly_count": 0,
        "dns_failure_count": 5 if anomalous else rng.randint(0, 1),
        "latency_rolling_zscore": (12.0 if anomalous else rng.uniform(-0.8, 0.8)),
        "ewma_ttfb_ms": lat * 0.55 + rng.uniform(-2.0, 2.0),
        "ewma_total_time_ms": lat * 0.9 + rng.uniform(-2.0, 2.0),
        "ewma_failure_rate": fail_r,
        "log_mean_ttfb_ms": (8.5 if anomalous else 3.8 + rng.uniform(-0.1, 0.1)),
        "log_mean_total_time_ms": (9.2 if anomalous else 4.6 + rng.uniform(-0.1, 0.1)),
        "log_p95_total_time_ms": (9.5 if anomalous else 4.8 + rng.uniform(-0.1, 0.1)),
        "consecutive_latency_increases": 10 if anomalous else rng.randint(0, 2),
        "consecutive_failed_probes": 8 if anomalous else 0,
        "failure_rate_trend": (0.9 if anomalous else rng.uniform(-0.01, 0.01)),
        # Ground-truth labels — MUST NEVER enter ML model
        "ground_truth_labels": (["HIGH_LATENCY"] if anomalous else ["NORMAL"]),
        "primary_ground_truth_label": ("HIGH_LATENCY" if anomalous else "NORMAL"),
        "is_anomalous": anomalous,
    }


def test_forbidden_columns_excluded_from_ml_inputs():
    for col in FORBIDDEN_ML_COLUMNS:
        assert col not in DEFAULT_ISOLATION_FOREST_FEATURES
        with pytest.raises(ValueError):
            validate_ml_feature_columns([col])


def test_chronological_train_eval_split_preserves_time_order():
    # Pass out-of-order records to ensure chronological sorting before split
    records = [_synthetic_feature_row(i) for i in reversed(range(20))]
    train, eval_set = chronological_train_eval_split(records, train_ratio=0.75)
    assert len(train) == 15
    assert len(eval_set) == 5
    assert train[-1]["window_start"] < eval_set[0]["window_start"]


def test_missing_features_imputed_cleanly():
    train = [
        _synthetic_feature_row(i, missing_optional=(i % 2 == 0)) for i in range(40)
    ]
    prep = MLFeaturePreprocessor(
        feature_columns=list(DEFAULT_ISOLATION_FOREST_FEATURES)
    )
    mat = prep.fit_transform(train)
    assert mat.shape == (40, len(DEFAULT_ISOLATION_FOREST_FEATURES))
    # Predict on all-missing optional fields
    test_mat = prep.transform([_synthetic_feature_row(50, missing_optional=True)])
    assert test_mat.shape == (1, len(DEFAULT_ISOLATION_FOREST_FEATURES))


def test_isolation_forest_fit_predict_reproducibility_and_score_semantics():
    train_data = [_synthetic_feature_row(i, anomalous=False) for i in range(200)]
    det1 = IsolationForestDetector(contamination=0.1, random_state=42)
    det2 = IsolationForestDetector(contamination=0.1, random_state=42)
    det1.fit(train_data)
    det2.fit(train_data)

    normal_rec = _synthetic_feature_row(70, anomalous=False)
    spike_rec = _synthetic_feature_row(71, anomalous=True)

    r_norm_1 = det1.detect(normal_rec)
    r_norm_2 = det2.detect(normal_rec)
    r_spike = det1.detect(spike_rec)

    assert r_norm_1.anomaly_score == pytest.approx(r_norm_2.anomaly_score)
    assert r_norm_1.detector_metadata["raw_prediction"] == 1
    assert r_norm_1.is_anomaly is False

    assert r_spike.detector_metadata["raw_prediction"] == -1
    assert r_spike.is_anomaly is True
    assert r_spike.anomaly_score < r_norm_1.anomaly_score
    assert "NOT a probability" in r_spike.detector_metadata["score_interpretation"]


def test_model_manager_save_load_and_versioning(tmp_path: Path):
    cfg = AnomalyDetectionConfig(min_training_samples=25)
    mgr = ModelManager(model_dir=tmp_path, config=cfg)

    train_records = [_synthetic_feature_row(i, anomalous=False) for i in range(100)]
    detector, meta = mgr.train_from_records(
        feature_records=train_records,
        website_id=None,
        model_version="if-v1.test",
    )
    assert meta["model_version"] == "if-v1.test"
    assert meta["training_sample_count"] == 80  # 80% chronological split of 100
    assert Path(meta["artifact_path"]).exists()

    loaded = mgr.load_detector_artifact(meta["artifact_path"])
    assert loaded.is_fitted is True
    assert loaded.model_version == "if-v1.test"
    assert loaded.preprocessor.feature_columns == list(
        DEFAULT_ISOLATION_FOREST_FEATURES
    )

    spike_res = loaded.detect(_synthetic_feature_row(99, anomalous=True))
    assert spike_res.is_anomaly is True


def test_model_manager_rejects_insufficient_training_data(tmp_path: Path):
    mgr = ModelManager(
        model_dir=tmp_path,
        config=AnomalyDetectionConfig(min_training_samples=30),
    )
    with pytest.raises(InsufficientTrainingDataError):
        mgr.train_from_records([_synthetic_feature_row(i) for i in range(10)])
