"""Integration tests for AnomalyDetectionEngine, Repository, Scheduler, and FastAPI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import text

import config
from anomaly_detection.anomaly_repository import AnomalyRepository
from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.detection_engine import AnomalyDetectionEngine
from anomaly_detection.isolation_forest import IsolationForestDetector
from anomaly_detection.model_manager import ModelManager
from anomaly_detection.utils import DetectorResult
from api.anomaly_router import set_anomaly_components
from api.app import app, scheduler, service
from database.db import init_db
from scheduler.anomaly_scheduler import AnomalyDetectionScheduler


def _feature_dict(idx: int, website_id: int = 1, anomalous: bool = False) -> dict:
    base = datetime(2026, 2, 1, 0, 0, 0, tzinfo=timezone.utc)
    start = base + timedelta(minutes=idx)
    lat = 2500.0 if anomalous else 110.0 + (idx % 4) * 3.0
    fail_r = 0.6 if anomalous else 0.0
    return {
        "website_id": website_id,
        "window_start": start,
        "window_end": start + timedelta(minutes=1),
        "window_duration": 60,
        "feature_version": "1.0.0",
        "probe_count": 10,
        "successful_probe_count": 4 if anomalous else 10,
        "failed_probe_count": 6 if anomalous else 0,
        "mean_dns_lookup_ms": 8.0,
        "mean_tcp_connect_ms": 15.0,
        "mean_tls_handshake_ms": 25.0,
        "mean_ttfb_ms": lat * 0.6,
        "mean_total_time_ms": lat,
        "p50_total_time_ms": lat,
        "p95_total_time_ms": lat * 1.2,
        "p99_total_time_ms": lat * 1.3,
        "min_total_time_ms": lat * 0.8,
        "max_total_time_ms": lat * 1.4,
        "std_total_time_ms": 12.0,
        "success_rate": 1.0 - fail_r,
        "failure_rate": fail_r,
        "http_4xx_count": 0,
        "http_5xx_count": 5 if anomalous else 0,
        "http_error_rate": 0.5 if anomalous else 0.0,
        "timeout_count": 1 if anomalous else 0,
        "connection_failure_count": 0,
        "min_ssl_expiry_days": 90,
        "avg_ssl_expiry_days": 90.0,
        "ssl_anomaly_count": 0,
        "dns_failure_count": 0,
        "rolling_stats": {},
        "latency_rolling_zscore": 5.5 if anomalous else 0.1,
        "ewma_ttfb_ms": 66.0,
        "ewma_total_time_ms": 110.0,
        "ewma_failure_rate": 0.0,
        "log_mean_ttfb_ms": 4.2,
        "log_mean_total_time_ms": 4.7,
        "log_p95_total_time_ms": 4.9,
        "log_max_total_time_ms": 5.0,
        "consecutive_latency_increases": 0,
        "consecutive_failed_probes": 0,
        "failure_rate_trend": 0.0,
    }


def test_detector_combination_strategies():
    engine = AnomalyDetectionEngine(
        config=AnomalyDetectionConfig(confirmation_min_detectors=2)
    )
    curr = _feature_dict(10, anomalous=True)

    res_single_flag = [
        DetectorResult(
            "static_threshold",
            True,
            "MEDIUM",
            2.0,
            ["mean_total_time_ms"],
            "High latency",
        ),
        DetectorResult("rolling_zscore", False, "NONE", 0.5, [], "Normal"),
        DetectorResult("ewma", False, "NONE", 0.0, [], "Normal"),
    ]
    # n_of_m (min 2) should NOT flag on single MEDIUM detector
    combined_nofm = engine.combine_detector_results(
        curr, res_single_flag, strategy="n_of_m"
    )
    assert combined_nofm.is_anomaly is False

    # any strategy SHOULD flag
    combined_any = engine.combine_detector_results(
        curr, res_single_flag, strategy="any"
    )
    assert combined_any.is_anomaly is True

    # Two independent detectors -> n_of_m flags
    res_two_flags = [
        DetectorResult(
            "static_threshold",
            True,
            "MEDIUM",
            2.0,
            ["mean_total_time_ms"],
            "High latency",
        ),
        DetectorResult(
            "rolling_zscore", True, "HIGH", 4.5, ["mean_total_time_ms"], "High Z"
        ),
        DetectorResult("ewma", False, "NONE", 0.0, [], "Normal"),
    ]
    combined_two = engine.combine_detector_results(
        curr, res_two_flags, strategy="n_of_m"
    )
    assert combined_two.is_anomaly is True
    assert combined_two.detector_metadata["agreement_count"] == 2


def test_engine_evaluate_window_with_isolation_forest():
    train = [_feature_dict(i, anomalous=False) for i in range(40)]
    iso = IsolationForestDetector(contamination=0.05, random_state=42).fit(train)
    engine = AnomalyDetectionEngine()

    combined, individuals = engine.evaluate_window(
        current_record=_feature_dict(45, anomalous=True),
        history_records=train[-10:],
        isolation_forest=iso,
        include_seasonal_and_changepoint=False,
    )
    methods = {r.detection_method for r in individuals}
    assert {"static_threshold", "rolling_zscore", "ewma", "isolation_forest"} <= methods
    assert combined.is_anomaly is True
    assert combined.severity in ("HIGH", "CRITICAL")


@pytest.mark.asyncio
async def test_repository_persistence_and_duplicate_prevention(tmp_path: Path):
    db_file = tmp_path / "anomaly_repo_test.db"
    init_db(db_file)
    repo = AnomalyRepository(db_url_or_path=str(db_file))
    await repo.init_tables()

    async with repo.engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO websites "
                "(id, name, url, is_active, check_interval,"
                " created_at, updated_at) "
                "VALUES (1, 'Site1', 'http://example.com',"
                " 1, 60, '2026-01-01T00:00:00Z',"
                " '2026-01-01T00:00:00Z')"
            )
        )

    now = datetime.now(timezone.utc)
    rec = DetectorResult(
        detection_method="static_threshold",
        is_anomaly=True,
        severity="HIGH",
        anomaly_score=3.2,
        detected_metrics=["mean_total_time_ms"],
        explanation="Latency exceeded threshold.",
        model_version="rule-v1",
    ).to_persistence_dict(
        website_id=1,
        window_start=now - timedelta(minutes=1),
        window_end=now,
        window_duration=60,
        detected_at=now,
    )

    first = await repo.save_detections_batch([rec])
    assert first == {"saved": 1, "skipped": 0}

    second = await repo.save_detections_batch([rec])
    assert second == {"saved": 0, "skipped": 1}

    stats = await repo.get_statistics()
    assert stats["total_detection_records"] == 1
    assert stats["total_anomalies"] == 1
    await repo.engine.dispose()


@pytest.fixture
def anomaly_api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "anomaly_api_test.db"
    model_dir = tmp_path / "models"
    init_db(db_file)
    service.db_path = db_file
    scheduler.db_path = db_file

    monkeypatch.setattr(config, "CHAOS_ENABLED", False)
    monkeypatch.setattr(config, "FEATURE_SCHEDULER_ENABLED", False)
    monkeypatch.setattr(config, "ANOMALY_DETECTION_SCHEDULER_ENABLED", False)
    monkeypatch.setattr(config, "CHAOS_API_TOKEN", "anomaly-admin-token")
    monkeypatch.setattr(config, "ANOMALY_MODEL_DIR", model_dir)

    repo = AnomalyRepository(db_url_or_path=str(db_file))
    mgr = ModelManager(
        repository=repo,
        model_dir=model_dir,
        config=AnomalyDetectionConfig(min_training_samples=20),
    )
    eng = AnomalyDetectionEngine(repository=repo, model_manager=mgr)
    set_anomaly_components(repo, mgr, eng)

    # Seed website 1 + 35 Phase 5 feature windows (30 normal + 5 anomalous)
    import sqlite3

    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "INSERT INTO websites "
            "(id, name, url, is_active, check_interval,"
            " created_at, updated_at) "
            "VALUES (1, 'Site1', 'http://example.com',"
            " 1, 60, '2026-01-01T00:00:00Z',"
            " '2026-01-01T00:00:00Z')"
        )
        for i in range(35):
            fd = _feature_dict(i, website_id=1, anomalous=(i >= 32))
            conn.execute(
                "INSERT INTO website_features ("
                "website_id, window_start, window_end, "
                "window_duration, feature_version, "
                "probe_count, successful_probe_count, "
                "failed_probe_count, "
                "mean_dns_lookup_ms, mean_tcp_connect_ms, "
                "mean_tls_handshake_ms, "
                "mean_ttfb_ms, mean_total_time_ms, "
                "p50_total_time_ms, p95_total_time_ms, "
                "p99_total_time_ms, min_total_time_ms, "
                "max_total_time_ms, std_total_time_ms, "
                "success_rate, failure_rate, "
                "http_4xx_count, http_5xx_count, "
                "http_error_rate, "
                "timeout_count, connection_failure_count, "
                "min_ssl_expiry_days, avg_ssl_expiry_days, "
                "ssl_anomaly_count, dns_failure_count, "
                "rolling_stats, latency_rolling_zscore, "
                "ewma_ttfb_ms, ewma_total_time_ms, "
                "ewma_failure_rate, log_mean_ttfb_ms, "
                "log_mean_total_time_ms, "
                "log_p95_total_time_ms, "
                "log_max_total_time_ms, "
                "consecutive_latency_increases, "
                "consecutive_failed_probes, "
                "failure_rate_trend, "
                "ground_truth_labels, created_at"
                ") VALUES ("
                "?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
                "?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
                "?,?,?,?,?,?)",
                (
                    1,
                    fd["window_start"].isoformat(),
                    fd["window_end"].isoformat(),
                    60,
                    "1.0.0",
                    fd["probe_count"],
                    fd["successful_probe_count"],
                    fd["failed_probe_count"],
                    fd["mean_dns_lookup_ms"],
                    fd["mean_tcp_connect_ms"],
                    fd["mean_tls_handshake_ms"],
                    fd["mean_ttfb_ms"],
                    fd["mean_total_time_ms"],
                    fd["p50_total_time_ms"],
                    fd["p95_total_time_ms"],
                    fd["p99_total_time_ms"],
                    fd["min_total_time_ms"],
                    fd["max_total_time_ms"],
                    fd["std_total_time_ms"],
                    fd["success_rate"],
                    fd["failure_rate"],
                    fd["http_4xx_count"],
                    fd["http_5xx_count"],
                    fd["http_error_rate"],
                    fd["timeout_count"],
                    fd["connection_failure_count"],
                    fd["min_ssl_expiry_days"],
                    fd["avg_ssl_expiry_days"],
                    fd["ssl_anomaly_count"],
                    fd["dns_failure_count"],
                    "{}",
                    fd["latency_rolling_zscore"],
                    fd["ewma_ttfb_ms"],
                    fd["ewma_total_time_ms"],
                    fd["ewma_failure_rate"],
                    fd["log_mean_ttfb_ms"],
                    fd["log_mean_total_time_ms"],
                    fd["log_p95_total_time_ms"],
                    fd["log_max_total_time_ms"],
                    fd["consecutive_latency_increases"],
                    fd["consecutive_failed_probes"],
                    fd["failure_rate_trend"],
                    "[]",
                    "2026-02-01T00:00:00Z",
                ),
            )
        conn.commit()

    with patch.object(scheduler, "start"):
        with patch.object(scheduler, "stop", new_callable=AsyncMock):
            with TestClient(app, raise_server_exceptions=True) as client:
                yield client, repo


def test_anomaly_api_train_detect_and_query_flow(anomaly_api_client):
    client, _ = anomaly_api_client
    headers = {"X-Chaos-Token": "anomaly-admin-token"}

    # 1. Auth required on train & detect
    assert client.post("/api/models/isolation-forest/train", json={}).status_code == 401
    assert client.post("/api/anomalies/detect", json={}).status_code == 401

    # 2. Train pooled Isolation Forest model
    train_resp = client.post(
        "/api/models/isolation-forest/train",
        json={"window_duration": 60, "contamination": 0.05, "random_state": 42},
        headers=headers,
    )
    assert train_resp.status_code == 201
    model_data = train_resp.json()
    model_id = model_data["model_id"]
    assert model_data["training_sample_count"] > 0

    # 3. Check model listing, detail, and status
    assert client.get("/api/models").status_code == 200
    assert client.get(f"/api/models/{model_id}").status_code == 200
    status_resp = client.get(f"/api/models/{model_id}/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["artifact_exists"] is True

    # 4. Run anomaly detection for website 1
    det_resp = client.post(
        "/api/anomalies/detect",
        json={"website_id": 1, "window_duration": 60},
        headers=headers,
    )
    assert det_resp.status_code == 200
    det_summary = det_resp.json()
    assert det_summary["windows_evaluated"] == 35
    assert det_summary["anomalies_flagged"] >= 3
    assert det_summary["records_saved"] > 0

    # 5. Re-running detection on same windows skips duplicates cleanly
    det_resp_2 = client.post(
        "/api/anomalies/detect",
        json={"website_id": 1, "window_duration": 60},
        headers=headers,
    )
    assert det_resp_2.status_code == 200
    assert det_resp_2.json()["records_saved"] == 0
    assert det_resp_2.json()["records_skipped"] > 0

    # 6. Query endpoints
    assert len(client.get("/api/anomalies/latest?only_anomalies=true").json()) >= 1
    assert len(client.get("/api/anomalies?website_id=1&limit=10").json()) == 10
    assert len(client.get("/api/anomalies/website/1").json()) >= 1
    assert len(client.get("/api/anomalies/website/1/history").json()) >= 1
    assert client.get("/api/anomalies/website/9999").status_code == 404

    stats = client.get("/api/anomalies/statistics").json()
    assert stats["total_anomalies"] >= 3
    assert stats["total_detection_records"] > 0


@pytest.mark.asyncio
async def test_anomaly_scheduler_cycle_and_overlap_guard(tmp_path: Path):
    db_file = tmp_path / "sched_anom.db"
    init_db(db_file)
    repo = AnomalyRepository(db_url_or_path=str(db_file))
    await repo.init_tables()
    eng = AnomalyDetectionEngine(repository=repo)
    sched = AnomalyDetectionScheduler(engine=eng, detection_interval=60)

    summary = await sched.run_detection_cycle()
    assert summary["status"] == "completed"
    assert summary["websites_evaluated"] == 0

    async with sched._job_lock:
        skipped = await sched.run_detection_cycle()
        assert skipped["status"] == "skipped"

    await repo.engine.dispose()
