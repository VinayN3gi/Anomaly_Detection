"""Integration tests for Phase 7 ExperimentRunner, MLflow, Reports, DB, and FastAPI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import random

from fastapi.testclient import TestClient
import pytest

import config
from api.app import app, service
from api.evaluation_router import set_evaluation_components
from database.db import init_db
from evaluation.config import EvaluationConfig
from evaluation.evaluation_repository import EvaluationRepository
from evaluation.experiment_runner import ExperimentRunner
from evaluation.mlflow_tracker import MLflowTracker
from evaluation.report_generator import ReportGenerator


def _synthetic_timeline(n: int = 100) -> tuple[list[dict], list[dict]]:
    """Build synthetic Phase 5 feature timeline + Phase 4 ground-truth events.

    - [0, 60): NORMAL (train)
    - [60, 80): 15 NORMAL + 5 HIGH_LATENCY (val)
    - [80, 100): 10 NORMAL + 5 HTTP_ERROR + 5 PERFORMANCE_DEGRADATION (test)
    """
    base = datetime(2026, 3, 1, 0, 0, 0, tzinfo=timezone.utc)
    events = [
        {
            "id": 1,
            "fault_uuid": "ev-normal-train",
            "website_id": 1,
            "fault_type": "baseline_normal",
            "ground_truth_label": "NORMAL",
            "severity": "NONE",
            "status": "COMPLETED",
            "actual_start_time": base,
            "actual_end_time": base + timedelta(minutes=70),
        },
        {
            "id": 2,
            "fault_uuid": "ev-val-lat",
            "website_id": 1,
            "fault_type": "latency",
            "ground_truth_label": "HIGH_LATENCY",
            "severity": "HIGH",
            "status": "COMPLETED",
            "actual_start_time": base + timedelta(minutes=70),
            "actual_end_time": base + timedelta(minutes=75),
        },
        {
            "id": 3,
            "fault_uuid": "ev-normal-val2",
            "website_id": 1,
            "fault_type": "baseline_normal",
            "ground_truth_label": "NORMAL",
            "severity": "NONE",
            "status": "COMPLETED",
            "actual_start_time": base + timedelta(minutes=75),
            "actual_end_time": base + timedelta(minutes=88),
        },
        {
            "id": 4,
            "fault_uuid": "ev-test-http",
            "website_id": 1,
            "fault_type": "http_error",
            "ground_truth_label": "HTTP_ERROR",
            "severity": "CRITICAL",
            "status": "COMPLETED",
            "actual_start_time": base + timedelta(minutes=88),
            "actual_end_time": base + timedelta(minutes=93),
        },
        {
            "id": 5,
            "fault_uuid": "ev-test-deg",
            "website_id": 1,
            "fault_type": "performance_degradation",
            "ground_truth_label": "PERFORMANCE_DEGRADATION",
            "severity": "HIGH",
            "status": "COMPLETED",
            "actual_start_time": base + timedelta(minutes=93),
            "actual_end_time": base + timedelta(minutes=98),
        },
        {
            "id": 6,
            "fault_uuid": "ev-normal-end",
            "website_id": 1,
            "fault_type": "baseline_normal",
            "ground_truth_label": "NORMAL",
            "severity": "NONE",
            "status": "COMPLETED",
            "actual_start_time": base + timedelta(minutes=98),
            "actual_end_time": base + timedelta(minutes=100),
        },
    ]

    features: list[dict] = []
    for i in range(n):
        rng = random.Random(i + 500)
        start = base + timedelta(minutes=i)
        is_lat = 70 <= i < 75
        is_http = 88 <= i < 93
        is_deg = 93 <= i < 98
        anomalous = is_lat or is_http or is_deg

        lat = 100.0 + rng.uniform(-10.0, 10.0)
        if is_lat:
            lat = 3500.0 + rng.uniform(0.0, 200.0)
        elif is_deg:
            lat = 2000.0 + (i - 93) * 400.0
        elif is_http:
            lat = 800.0 + rng.uniform(0.0, 100.0)

        fail_r = 0.85 if is_http else (0.35 if is_lat else rng.uniform(0.0, 0.01))
        features.append(
            {
                "website_id": 1,
                "window_start": start,
                "window_end": start + timedelta(minutes=1),
                "window_duration": 60,
                "feature_version": "1.0.0",
                "probe_count": 10,
                "successful_probe_count": 2 if is_http else 10,
                "failed_probe_count": 8 if is_http else 0,
                "mean_dns_lookup_ms": 8.0 + rng.uniform(-1.0, 1.0),
                "mean_tcp_connect_ms": (
                    200.0 if anomalous else 12.0 + rng.uniform(-2.0, 2.0)
                ),
                "mean_tls_handshake_ms": (
                    200.0 if anomalous else 22.0 + rng.uniform(-3.0, 3.0)
                ),
                "mean_ttfb_ms": lat * 0.6,
                "mean_total_time_ms": lat,
                "p50_total_time_ms": lat,
                "p95_total_time_ms": lat * 1.25,
                "p99_total_time_ms": lat * 1.35,
                "min_total_time_ms": lat * 0.8,
                "max_total_time_ms": lat * 1.4,
                "std_total_time_ms": (
                    120.0 if anomalous else 4.0 + rng.uniform(-1.0, 1.0)
                ),
                "success_rate": 1.0 - fail_r,
                "failure_rate": fail_r,
                "http_4xx_count": 0,
                "http_5xx_count": 8 if is_http else 0,
                "http_error_rate": 0.8 if is_http else 0.0,
                "timeout_count": 3 if is_lat else 0,
                "connection_failure_count": 0,
                "min_ssl_expiry_days": 90,
                "avg_ssl_expiry_days": 90.0,
                "ssl_anomaly_count": 0,
                "dns_failure_count": 0,
                "rolling_stats": {},
                "latency_rolling_zscore": 8.5 if anomalous else rng.uniform(-0.5, 0.5),
                "ewma_ttfb_ms": 60.0 + rng.uniform(-2.0, 2.0),
                "ewma_total_time_ms": 100.0 + rng.uniform(-3.0, 3.0),
                "ewma_failure_rate": 0.0,
                "log_mean_ttfb_ms": 7.5 if anomalous else 4.1,
                "log_mean_total_time_ms": 8.1 if anomalous else 4.6,
                "log_p95_total_time_ms": 8.3 if anomalous else 4.8,
                "log_max_total_time_ms": 8.5 if anomalous else 4.9,
                "consecutive_latency_increases": 5 if is_deg else 0,
                "consecutive_failed_probes": 4 if is_http else 0,
                "failure_rate_trend": 0.8 if is_http else 0.0,
                # Ground-truth metadata (never enters ML input)
                "is_anomalous": anomalous,
                "primary_ground_truth_label": (
                    "HTTP_ERROR"
                    if is_http
                    else (
                        "HIGH_LATENCY"
                        if is_lat
                        else ("PERFORMANCE_DEGRADATION" if is_deg else "NORMAL")
                    )
                ),
            }
        )
    return features, events


@pytest.mark.asyncio
async def test_chronological_experiment_mlflow_db_and_reports(tmp_path: Path):
    db_file = tmp_path / "eval_test.db"
    init_db(db_path=db_file)
    repo = EvaluationRepository(db_url_or_path=str(db_file))
    await repo.init_tables()

    mlflow_db = tmp_path / "mlflow.db"
    tracking_uri = f"sqlite:///{mlflow_db.as_posix()}"
    reports_dir = tmp_path / "reports"

    cfg = EvaluationConfig(
        mlflow_tracking_uri=tracking_uri,
        mlflow_experiment_name="test-website-anomaly-eval",
        reports_dir=reports_dir,
        isolation_forest_contaminations=(0.03, 0.05),
        zscore_thresholds=(2.5, 3.0),
    )
    tracker = MLflowTracker(
        tracking_uri=tracking_uri,
        experiment_name="test-website-anomaly-eval",
        config=cfg,
    )
    runner = ExperimentRunner(
        repository=repo,
        tracker=tracker,
        report_generator=ReportGenerator(reports_dir=reports_dir, config=cfg),
        config=cfg,
    )

    features, events = _synthetic_timeline(100)
    res = await runner.run_chronological_experiment(
        feature_records=features,
        chaos_events=events,
        random_state=42,
        tune_on_validation=True,
        persist_to_db=True,
        log_to_mlflow=True,
        export_reports=True,
    )

    assert res["status"] == "COMPLETED"
    assert res["best_online_method"] is not None
    assert len(res["comparison_table"]) >= 5
    assert len(res["tuning_results"]) == 4  # 2 IF + 2 ZScore

    # Verify MLflow experiment, runs, params, metrics, and artifacts
    exps = tracker.list_experiments()
    assert exps["available"] is True
    assert any(e["name"] == "test-website-anomaly-eval" for e in exps["experiments"])

    logged_ml = [r for r in res["mlflow_runs"] if r["status"] == "LOGGED"]
    assert len(logged_ml) == len(res["comparison_table"])
    sample_run = tracker.get_run(logged_ml[0]["mlflow_run_id"])
    assert sample_run["available"] is True
    assert "f1_score" in sample_run["metrics"]
    assert "detection_method" in sample_run["params"]

    # Verify CSV and JSON reports exported
    assert Path(res["export_paths"]["json"]).exists()
    assert Path(res["export_paths"]["comparison_csv"]).exists()
    assert Path(res["export_paths"]["fault_categories_csv"]).exists()

    # Verify DB persistence
    runs = await repo.list_runs()
    assert len(runs) == len(res["comparison_table"])
    metrics = await repo.get_run_metrics(runs[0].id)
    assert len(metrics) > 10

    await repo.engine.dispose()


@pytest.mark.asyncio
async def test_mlflow_graceful_failure_when_unreachable(tmp_path: Path):
    tracker = MLflowTracker(
        tracking_uri="http://127.0.0.1:59999",
        experiment_name="unreachable-test",
    )
    res = tracker.log_evaluation_run(
        run_name="test-run",
        detection_method="static_threshold",
        model_version="v1",
        feature_version="1.0.0",
        parameters={"max_latency": 2000},
        classification_metrics={"f1_score": 0.9, "tp": 1, "tn": 1, "fp": 0, "fn": 0},
        operational_metrics={"event_detection_rate": 1.0},
        fault_category_report={},
        metadata={},
    )
    assert res["status"] == "MLFLOW_UNAVAILABLE"
    assert res["mlflow_run_id"] is None


@pytest.fixture
def eval_api_client(tmp_path: Path):
    db_file = tmp_path / "eval_api.db"
    init_db(db_path=db_file)
    orig_db = service.db_path
    service.db_path = db_file

    import sqlite3

    base = datetime(2026, 3, 2, 0, 0, 0, tzinfo=timezone.utc)
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "INSERT INTO websites "
            "(id, name, url, is_active, check_interval, created_at, updated_at) "
            "VALUES (1, 'EvalSite', 'http://example.com', 1, 60, "
            "'2026-03-02T00:00:00Z', '2026-03-02T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO chaos_experiments "
            "(id, name, website_id, target_url, status, created_at, "
            "planned_start_time, planned_end_time) "
            "VALUES (1, 'EvalExp', 1, 'http://chaos-target:8080', "
            "'COMPLETED', '2026-03-02T00:00:00Z', ?, ?)",
            (base.isoformat(), (base + timedelta(minutes=10)).isoformat()),
        )
        conn.execute(
            "INSERT INTO chaos_events "
            "(id, fault_uuid, experiment_id, website_id, target_url, fault_type, "
            "fault_parameters, sequence_order, scheduled_start_time, scheduled_end_time, "
            "actual_start_time, actual_end_time, status, ground_truth_label, severity, created_at) "
            "VALUES (1, 'f-norm', 1, 1, 'http://chaos-target:8080', 'baseline_normal', "
            "'{}', 0, ?, ?, ?, ?, 'COMPLETED', 'NORMAL', 'NONE', ?)",
            (
                base.isoformat(),
                (base + timedelta(minutes=5)).isoformat(),
                base.isoformat(),
                (base + timedelta(minutes=5)).isoformat(),
                base.isoformat(),
            ),
        )
        conn.execute(
            "INSERT INTO chaos_events "
            "(id, fault_uuid, experiment_id, website_id, target_url, fault_type, "
            "fault_parameters, sequence_order, scheduled_start_time, scheduled_end_time, "
            "actual_start_time, actual_end_time, status, ground_truth_label, severity, created_at) "
            "VALUES (2, 'f-lat', 1, 1, 'http://chaos-target:8080', 'latency', "
            "'{}', 1, ?, ?, ?, ?, 'COMPLETED', 'HIGH_LATENCY', 'HIGH', ?)",
            (
                (base + timedelta(minutes=5)).isoformat(),
                (base + timedelta(minutes=10)).isoformat(),
                (base + timedelta(minutes=5)).isoformat(),
                (base + timedelta(minutes=10)).isoformat(),
                base.isoformat(),
            ),
        )
        for m in range(10):
            ws = base + timedelta(minutes=m)
            we = ws + timedelta(minutes=1)
            is_anom = 1 if m >= 5 else 0
            conn.execute(
                "INSERT INTO anomaly_detections "
                "(website_id, window_start, window_end, window_duration, is_anomaly, "
                "severity, detection_method, anomaly_score, detected_metrics, "
                "explanation, model_version, detector_metadata, detected_at) "
                "VALUES (1, ?, ?, 60, ?, ?, 'static_threshold', ?, '[]', 'test', "
                "'rule-v1', '{}', ?)",
                (
                    ws.isoformat(),
                    we.isoformat(),
                    is_anom,
                    "HIGH" if is_anom else "NONE",
                    2.5 if is_anom else 0.0,
                    we.isoformat(),
                ),
            )

    repo = EvaluationRepository(db_url_or_path=str(db_file))
    mlflow_api_db = tmp_path / "mlflow_api.db"
    cfg = EvaluationConfig(
        mlflow_tracking_uri=f"sqlite:///{mlflow_api_db.as_posix()}",
        mlflow_experiment_name="api-eval-test",
        reports_dir=tmp_path / "reports_api",
    )
    tracker = MLflowTracker(config=cfg)
    rep_gen = ReportGenerator(config=cfg)
    runner = ExperimentRunner(
        repository=repo, tracker=tracker, report_generator=rep_gen, config=cfg
    )
    set_evaluation_components(repo, runner, tracker, rep_gen)

    with TestClient(app) as client:
        set_evaluation_components(repo, runner, tracker, rep_gen)
        yield client

    service.db_path = orig_db


def test_evaluation_and_mlflow_api_endpoints(eval_api_client: TestClient):
    headers = {"X-Chaos-Token": config.CHAOS_API_TOKEN}

    # Unauthenticated POST rejected
    unauth = eval_api_client.post("/api/evaluation/run", json={"mode": "persisted"})
    assert unauth.status_code == 401

    # Authenticated evaluation run
    run_resp = eval_api_client.post(
        "/api/evaluation/run",
        headers=headers,
        json={"website_id": 1, "window_duration": 60, "mode": "persisted"},
    )
    assert run_resp.status_code == 200, run_resp.text
    body = run_resp.json()
    assert body["status"] == "COMPLETED"
    assert body["best_online_method"] == "static_threshold"
    assert len(body["persisted_runs"]) == 1
    run_id = body["persisted_runs"][0]["id"]
    ml_run_id = body["persisted_runs"][0]["mlflow_run_id"]

    # Query runs & metrics
    assert eval_api_client.get("/api/evaluation/runs").status_code == 200
    assert eval_api_client.get(f"/api/evaluation/runs/{run_id}").status_code == 200
    assert eval_api_client.get("/api/evaluation/runs/999999").status_code == 404
    metrics_resp = eval_api_client.get(f"/api/evaluation/runs/{run_id}/metrics")
    assert metrics_resp.status_code == 200
    assert len(metrics_resp.json()) > 5

    # Comparison, fault categories & export
    comp = eval_api_client.get("/api/evaluation/comparison")
    assert comp.status_code == 200
    assert comp.json()["comparison_table"][0]["f1_score"] == pytest.approx(1.0)

    fc = eval_api_client.get("/api/evaluation/fault-categories")
    assert fc.status_code == 200
    assert "static_threshold" in fc.json()["fault_categories_by_method"]

    exp_json = eval_api_client.get("/api/evaluation/export?format=json")
    assert exp_json.status_code == 200
    exp_csv = eval_api_client.get(
        "/api/evaluation/export?format=csv&report_type=comparison"
    )
    assert exp_csv.status_code == 200
    assert "text/csv" in exp_csv.headers["content-type"]

    # MLflow endpoints
    ml_exps = eval_api_client.get("/api/mlflow/experiments")
    assert ml_exps.status_code == 200
    assert ml_exps.json()["available"] is True
    if ml_run_id:
        ml_run = eval_api_client.get(f"/api/mlflow/runs/{ml_run_id}")
        assert ml_run.status_code == 200
        assert ml_run.json()["run_id"] == ml_run_id
