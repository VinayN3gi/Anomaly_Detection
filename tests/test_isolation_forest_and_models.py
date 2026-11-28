"""Unit and integration tests for Isolation Forest, ModelManager, and ML leakage guards."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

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
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    start = base + timedelta(minutes=idx)
    lat = (950.0 + (idx % 5) * 30.0) if anomalous else (100.0 + (idx % 5) * 4.0)
    fail_r = 0.45 if anomalous else 0.0
    return {
        "website_id": website_id,
        "window_start": start,
        "window_end": start + timedelta(minutes=1),
        "window_duration": 60,
        "feature_version": "1.0.0",
        "mean_dns_lookup_ms": None if missing_optional else (45.0 if anomalous else 6.0),
        "mean_tcp_connect_ms": 120.0 if anomalous else 12.0,
        "mean_tls_handshake_ms": None if missing_optional else (180.0 if anomalous else 22.0),
        "mean_ttfb_ms": lat * 0.6,
        "mean_total_time_ms": lat,
        "p95_total_time_ms": lat * 1.25,
        "std_total_time_ms": 80.0 if anomalous else 5.0,
        "failure_rate": fail_r,
        "http_error_rate": 0.40 if anomalous else 0.0,
        "http_5xx_count": 4 if anomalous else 0,
        "http_4xx_count": 0,
        "timeout_count": 2 if anomalous else 0,
        "connection_failure_count": 0,
        "min_ssl_expiry_days": 90,
        "ssl_anomaly_count": 0,
        "dns_failure_count": 0,
        "latency_rolling_zscore": 5.2 if anomalous else 0.1,
        "ewma_ttfb_ms": lat * 0.55,
        "ewma_total_time_ms": lat * 0.9,
        "ewma_failure_rate": fail_r,
        "log_mean_ttfb_ms": 5.0 if anomalous else 3.8,
        "log_mean_total_time_ms": 6.8 if anomalous else 4.6,
        "log_p95_total_time_ms": 7.1 if anomalous else 4.8,
        "consecutive_latency_increases": 4 if anomalous else 0,
        "consecutive_failed_probes": 3 if anomalous else 0,
        "failure_rate_trend": 0.15 if anomalous else 0.0,
        # Ground-truth labels present on record — MUST NEVER enter ML model
        "ground_truth_labels": ["HIGH_LATENCY"] if anomalous else ["NORMAL"],
        "primary_ground_truth_label": "HIGH_LATENCY" if anomalous else "NORMAL",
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
    train = [_synthetic_feature_row(i, missing_optional=(i % 2 == 0)) for i in range(40)]
    prep = MLFeaturePreprocessor(feature_columns=list(DEFAULT_ISOLATION_FOREST_FEATURES))
    mat = prep.fit_transform(train)
    assert mat.shape == (40, len(DEFAULT_ISOLATION_FOREST_FEATURES))
    # Predict on all-missing optional fields
    test_mat = prep.transform([_synthetic_feature_row(50, missing_optional=True)])
    assert test_mat.shape == (1, len(DEFAULT_ISOLATION_FOREST_FEATURES))


def test_isolation_forest_fit_predict_reproducibility_and_score_semantics():
    train_data = [_synthetic_feature_row(i, anomalous=False) for i in range(60)]
    det1 = IsolationForestDetector(contamination=0.05, random_state=42)
    det2 = IsolationForestDetector(contamination=0.05, random_state=42)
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

    train_records = [_synthetic_feature_row(i, anomalous=False) for i in range(40)]
    detector, meta = mgr.train_from_records(
        feature_records=train_records,
        website_id=None,
        model_version="if-v1.test",
    )
    assert meta["model_version"] == "if-v1.test"
    assert meta["training_sample_count"] == 32  # 80% chronological split of 40
    assert Path(meta["artifact_path"]).exists()

    loaded = mgr.load_detector_artifact(meta["artifact_path"])
    assert loaded.is_fitted is True
    assert loaded.model_version == "if-v1.test"
    assert loaded.preprocessor.feature_columns == list(DEFAULT_ISOLATION_FOREST_FEATURES)

    spike_res = loaded.detect(_synthetic_feature_row(99, anomalous=True))
    assert spike_res.is_anomaly is True


def test_model_manager_rejects_insufficient_training_data(tmp_path: Path):
    mgr = ModelManager(
        model_dir=tmp_path,
        config=AnomalyDetectionConfig(min_training_samples=30),
    )
    with pytest.raises(InsufficientTrainingDataError):
        mgr.train_from_records([_synthetic_feature_row(i) for i in range(10)])
