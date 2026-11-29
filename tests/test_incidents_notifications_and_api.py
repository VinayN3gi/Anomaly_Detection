"""Integration tests for Phase 8 Incidents, Notifications, Concurrency & FastAPI."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient
import pytest

import config
from alerting.alert_repository import AlertRepository
from alerting.alert_service import AlertProcessingPipeline
from alerting.config import AlertingConfig
from api.alerting_router import set_alerting_components
from api.app import app, service
from database.db import init_db
from notifications.base import NotificationPayload
from notifications.email import EmailNotificationChannel
from notifications.in_app import InAppNotificationChannel
from notifications.notification_service import NotificationService
from notifications.slack import SlackNotificationChannel


def _seed_alerting_db(db_file: Path, with_recovery_probes: bool = False) -> datetime:
    base = datetime(2026, 4, 2, 0, 0, 0, tzinfo=timezone.utc)
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "INSERT INTO websites "
            "(id, name, url, is_active, check_interval, created_at, updated_at) "
            "VALUES (1, 'AlertSite', 'http://example.com', 1, 60, ?, ?)",
            (base.isoformat(), base.isoformat()),
        )
        # Seed 4 anomalous windows (sufficient for 3-of-5 N-of-M confirmation)
        for m in range(4):
            ws = base + timedelta(minutes=m)
            we = ws + timedelta(minutes=1)
            conn.execute(
                "INSERT INTO anomaly_detections "
                "(website_id, window_start, window_end, window_duration, is_anomaly, "
                "severity, detection_method, anomaly_score, detected_metrics, "
                "explanation, model_version, detector_metadata, detected_at) "
                "VALUES (1, ?, ?, 60, 1, ?, 'isolation_forest', ?, ?, 'Spike', "
                "'if-v1', '{}', ?)",
                (
                    ws.isoformat(),
                    we.isoformat(),
                    "CRITICAL" if m == 3 else "HIGH",
                    -0.35,
                    '["mean_total_time_ms"]',
                    we.isoformat(),
                ),
            )
        if with_recovery_probes:
            for p_idx in range(3):
                pts = base + timedelta(minutes=5 + p_idx)
                conn.execute(
                    "INSERT INTO monitoring_results "
                    "(website_id, timestamp, is_up, status, http_status_code, "
                    "response_time_ms, ttfb_ms, dns_time_ms, ssl_valid, "
                    "response_size_bytes, redirect_count, dns_success, is_success) "
                    "VALUES (1, ?, 1, 'UP', 200, 95.0, 40.0, 5.0, 1, 512, 0, 1, 1)",
                    (pts.isoformat(),),
                )
    return base


@pytest.mark.asyncio
async def test_mocked_email_slack_inapp_and_retry_deduplication(tmp_path: Path):
    db_file = tmp_path / "notif_test.db"
    init_db(db_path=db_file)
    repo = AlertRepository(db_url_or_path=str(db_file))

    # Mock SMTP client
    smtp_client = MagicMock()
    smtp_ctx = MagicMock()
    smtp_ctx.__enter__.return_value = smtp_client
    smtp_factory = MagicMock(return_value=smtp_ctx)

    email_ch = EmailNotificationChannel(
        enabled=True,
        smtp_host="smtp.test.local",
        smtp_port=587,
        smtp_username="user",
        smtp_password="super-secret-password",
        sender="alerts@test.local",
        default_recipients=["ops@test.local"],
        smtp_factory=smtp_factory,
    )

    # Mock Slack httpx client (fails first, succeeds on retry)
    mock_http = AsyncMock()
    resp_fail = MagicMock(status_code=500)
    resp_ok = MagicMock(status_code=200)
    mock_http.post.side_effect = [resp_fail, resp_ok]

    slack_ch = SlackNotificationChannel(
        enabled=True,
        webhook_url="https://hooks.slack.com/services/T000/B000/SECRET_TOKEN",
        http_client=mock_http,
    )
    in_app_ch = InAppNotificationChannel(enabled=True)

    notif_svc = NotificationService(
        repository=repo,
        channels={"in_app": in_app_ch, "email": email_ch, "slack": slack_ch},
        max_retries=3,
    )

    payload = NotificationPayload(
        channel="all",
        recipient="",
        subject="[HIGH] Incident Opened: High latency",
        message="Latency exceeded threshold",
        severity="HIGH",
        event_kind="INCIDENT_OPENED",
        dedup_key="inc:1:ev:INCIDENT_OPENED:1",
    )
    results = await notif_svc.dispatch_for_event(payload)
    assert len(results) == 3
    by_ch = {r["channel"]: r for r in results}
    assert by_ch["in_app"]["status"] == "SENT"
    assert by_ch["email"]["status"] == "SENT"
    assert by_ch["slack"]["status"] == "FAILED"
    # Ensure Slack webhook secret is masked in DB record
    assert "SECRET_TOKEN" not in by_ch["slack"]["recipient"]
    assert smtp_client.login.called

    # Deduplication prevents second send with identical dedup_key
    dup_results = await notif_svc.dispatch_for_event(payload)
    assert dup_results == []

    # Retry recovers failed Slack notification
    retry_res = await notif_svc.retry_pending_notifications()
    assert retry_res["retried"] == 1
    assert retry_res["sent"] == 1

    await repo.engine.dispose()


@pytest.mark.asyncio
async def test_concurrent_processing_idempotency_and_recovery_lifecycle(tmp_path: Path):
    db_file = tmp_path / "alert_pipeline.db"
    init_db(db_path=db_file)
    base = _seed_alerting_db(db_file, with_recovery_probes=False)
    repo = AlertRepository(db_url_or_path=str(db_file))

    cfg = AlertingConfig(
        confirmation_mode="n_of_m",
        confirmation_n=3,
        confirmation_m=5,
        cooldown_seconds=600,
        recovery_consecutive_probes=3,
    )
    pipeline = AlertProcessingPipeline(repository=repo, config=cfg)

    # Run two concurrent workers simultaneously -> idempotent, zero duplicate incidents
    r1, r2 = await asyncio.gather(
        pipeline.process_detections(website_id=1, now_utc=base + timedelta(minutes=10)),
        pipeline.process_detections(website_id=1, now_utc=base + timedelta(minutes=10)),
    )
    # 1 ml_anomaly incident + 1 performance incident (no duplicates across concurrent workers)
    assert (r1["incidents_created"] + r2["incidents_created"]) == 2
    assert (r1["alerts_created"] + r2["alerts_created"]) >= 2

    incidents = await repo.list_incidents(website_id=1)
    assert len(incidents) == 2
    inc = next(i for i in incidents if i.alert_category == "ml_anomaly")
    assert inc.status == "OPEN"
    # Second confirmed window escalated severity from HIGH -> CRITICAL
    assert inc.severity == "CRITICAL"

    # Now insert 3 consecutive healthy probes after last_detected_at -> automatic recovery!
    with sqlite3.connect(db_file) as conn:
        for p_idx in range(3):
            pts = base + timedelta(minutes=6 + p_idx)
            conn.execute(
                "INSERT INTO monitoring_results "
                "(website_id, timestamp, is_up, status, http_status_code, "
                "response_time_ms, ttfb_ms, dns_time_ms, ssl_valid, "
                "response_size_bytes, redirect_count, dns_success, is_success) "
                "VALUES (1, ?, 1, 'UP', 200, 90.0, 35.0, 5.0, 1, 512, 0, 1, 1)",
                (pts.isoformat(),),
            )

    rec_res = await pipeline.check_all_recoveries(
        website_id=1, now_utc=base + timedelta(minutes=10)
    )
    assert rec_res["resolved_count"] == 2
    resolved_inc = await repo.get_incident_or_raise(inc.id)
    assert resolved_inc.status == "RESOLVED"
    assert resolved_inc.resolved_at is not None

    events = await repo.list_incident_events(inc.id)
    ev_types = [e.event_type for e in events]
    assert "CREATED" in ev_types
    assert "RECOVERY_DETECTED" in ev_types
    assert "RESOLVED" in ev_types

    # Recurring anomaly within reopen window reopens the resolved incident
    with sqlite3.connect(db_file) as conn:
        ws = base + timedelta(minutes=10)
        we = ws + timedelta(minutes=1)
        conn.execute(
            "INSERT INTO anomaly_detections "
            "(website_id, window_start, window_end, window_duration, is_anomaly, "
            "severity, detection_method, anomaly_score, detected_metrics, "
            "explanation, model_version, detector_metadata, detected_at) "
            "VALUES (1, ?, ?, 60, 1, 'HIGH', 'isolation_forest', -0.4, "
            "'[\"mean_total_time_ms\"]', 'Recurring spike', 'if-v1', '{}', ?)",
            (ws.isoformat(), we.isoformat(), we.isoformat()),
        )
    reopen_res = await pipeline.process_detections(
        website_id=1, now_utc=base + timedelta(minutes=12)
    )
    assert reopen_res["alerts_created"] >= 1
    reopened = await repo.get_incident_or_raise(inc.id)
    assert reopened.status == "OPEN"

    await repo.engine.dispose()


@pytest.fixture
def alerting_api_client(tmp_path: Path):
    db_file = tmp_path / "alerting_api.db"
    init_db(db_path=db_file)
    _seed_alerting_db(db_file, with_recovery_probes=False)
    orig_db = service.db_path
    service.db_path = db_file

    repo = AlertRepository(db_url_or_path=str(db_file))
    cfg = AlertingConfig(confirmation_mode="n_of_m", confirmation_n=2, confirmation_m=5)
    pipeline = AlertProcessingPipeline(repository=repo, config=cfg)
    set_alerting_components(repo, pipeline=pipeline)

    with TestClient(app) as client:
        set_alerting_components(repo, pipeline=pipeline)
        yield client

    service.db_path = orig_db


def test_alerting_incidents_notifications_and_auth_api(alerting_api_client: TestClient):
    headers = {"X-Chaos-Token": config.CHAOS_API_TOKEN}

    # Unauthenticated mutation endpoints rejected with 401
    assert (
        alerting_api_client.post(
            "/api/alerting/process", json={"website_id": 1}
        ).status_code
        == 401
    )
    assert (
        alerting_api_client.post(
            "/api/alert-rules",
            json={"name": "r1", "rule_type": "availability", "severity": "HIGH"},
        ).status_code
        == 401
    )

    # Create, list, update, and delete alert rule
    create_r = alerting_api_client.post(
        "/api/alert-rules",
        headers=headers,
        json={
            "name": "custom_latency_rule",
            "rule_type": "performance",
            "condition_config": {
                "metric": "mean_total_time_ms",
                "operator": ">",
                "threshold": 500,
            },
            "severity": "HIGH",
            "website_id": 1,
        },
    )
    assert create_r.status_code == 201
    rule_id = create_r.json()["id"]
    assert (
        alerting_api_client.patch(
            f"/api/alert-rules/{rule_id}",
            headers=headers,
            json={"enabled": False},
        ).status_code
        == 200
    )
    assert (
        alerting_api_client.get(f"/api/alert-rules/{rule_id}").json()["enabled"]
        is False
    )
    assert (
        alerting_api_client.delete(
            f"/api/alert-rules/{rule_id}", headers=headers
        ).status_code
        == 204
    )

    # Trigger alert processing
    proc = alerting_api_client.post(
        "/api/alerting/process",
        headers=headers,
        json={"website_id": 1, "window_duration": 60},
    )
    assert proc.status_code == 200, proc.text
    assert proc.json()["alerts_created"] >= 2
    assert proc.json()["incidents_created"] == 2

    # Query alerts & statistics
    assert len(alerting_api_client.get("/api/alerts/website/1").json()) >= 2
    stats = alerting_api_client.get("/api/alerts/statistics").json()
    assert stats["active_incidents"] == 2

    # Incident lifecycle: list active -> acknowledge -> resolve -> events
    active_incs = alerting_api_client.get("/api/incidents/active").json()
    assert len(active_incs) == 2
    inc_id = active_incs[0]["id"]

    ack = alerting_api_client.post(
        f"/api/incidents/{inc_id}/acknowledge",
        headers=headers,
        json={"note": "Investigating"},
    )
    assert ack.status_code == 200 and ack.json()["status"] == "ACKNOWLEDGED"

    res = alerting_api_client.post(
        f"/api/incidents/{inc_id}/resolve",
        headers=headers,
        json={"note": "Mitigated"},
    )
    assert res.status_code == 200 and res.json()["status"] == "RESOLVED"
    assert len(alerting_api_client.get(f"/api/incidents/{inc_id}/events").json()) >= 3

    # In-app notifications: unread -> mark read -> test channel
    unread = alerting_api_client.get("/api/notifications/unread").json()
    assert len(unread) >= 1
    notif_id = unread[0]["id"]
    assert (
        alerting_api_client.post(
            f"/api/notifications/{notif_id}/read", headers=headers
        ).json()["is_read"]
        is True
    )
    test_ch = alerting_api_client.post(
        "/api/notifications/test",
        headers=headers,
        json={"channel": "in_app"},
    )
    assert test_ch.status_code == 200 and test_ch.json()["status"] == "SENT"
