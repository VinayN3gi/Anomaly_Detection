"""Database Layer for Universal Website Monitoring.

Provides persistent storage, connection pooling conventions, and schema
management for registered websites and time-series monitoring metrics.
Supports both direct SQLite access and SQLAlchemy engine/session interoperability.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from typing import Any, Generator

import config
from monitoring.engine import WebsiteCheckResult

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS websites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT UNIQUE NOT NULL,
    name TEXT,
    check_interval INTEGER NOT NULL DEFAULT 60,
    is_active INTEGER NOT NULL DEFAULT 1,
    owner_id INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    is_up INTEGER NOT NULL,
    status TEXT NOT NULL,
    http_status_code INTEGER,
    response_time_ms REAL NOT NULL,
    ttfb_ms REAL NOT NULL,
    dns_time_ms REAL NOT NULL,
    ssl_valid INTEGER,
    ssl_expiry_date TEXT,
    ssl_days_remaining INTEGER,
    response_size_bytes INTEGER NOT NULL,
    redirect_count INTEGER NOT NULL DEFAULT 0,
    resolved_ip TEXT,
    error_message TEXT,
    dns_lookup_ms REAL,
    tcp_connect_ms REAL,
    tls_handshake_ms REAL,
    download_ms REAL,
    total_time_ms REAL,
    http_status INTEGER,
    ssl_expiry_days INTEGER,
    dns_success INTEGER NOT NULL DEFAULT 1,
    is_success INTEGER NOT NULL DEFAULT 1,
    error_type TEXT,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS monitoring_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    is_up INTEGER NOT NULL,
    status TEXT NOT NULL,
    http_status_code INTEGER,
    response_time_ms REAL NOT NULL,
    ttfb_ms REAL NOT NULL,
    dns_time_ms REAL NOT NULL,
    ssl_valid INTEGER,
    ssl_expiry_date TEXT,
    ssl_days_remaining INTEGER,
    response_size_bytes INTEGER NOT NULL,
    redirect_count INTEGER NOT NULL DEFAULT 0,
    resolved_ip TEXT,
    error_message TEXT,
    dns_lookup_ms REAL,
    tcp_connect_ms REAL,
    tls_handshake_ms REAL,
    download_ms REAL,
    total_time_ms REAL,
    http_status INTEGER,
    ssl_expiry_days INTEGER,
    dns_success INTEGER NOT NULL DEFAULT 1,
    is_success INTEGER NOT NULL DEFAULT 1,
    error_type TEXT,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_checks_website_time
ON monitoring_checks(website_id, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_results_website_time
ON monitoring_results(website_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS chaos_experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    website_id INTEGER NOT NULL,
    target_url TEXT NOT NULL,
    scenario_name TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL,
    planned_start_time TEXT NOT NULL,
    planned_end_time TEXT NOT NULL,
    actual_start_time TEXT,
    actual_end_time TEXT,
    error_message TEXT,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS chaos_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fault_uuid TEXT UNIQUE NOT NULL,
    experiment_id INTEGER NOT NULL,
    website_id INTEGER NOT NULL,
    target_url TEXT NOT NULL,
    fault_type TEXT NOT NULL,
    fault_parameters TEXT NOT NULL DEFAULT '{}',
    sequence_order INTEGER NOT NULL DEFAULT 0,
    scheduled_start_time TEXT NOT NULL,
    scheduled_end_time TEXT NOT NULL,
    actual_start_time TEXT,
    actual_end_time TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING',
    ground_truth_label TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'MEDIUM',
    error_message TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (experiment_id) REFERENCES chaos_experiments(id) ON DELETE CASCADE,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_chaos_events_website_actual_window
ON chaos_events(website_id, actual_start_time, actual_end_time);

CREATE INDEX IF NOT EXISTS idx_chaos_events_experiment_seq
ON chaos_events(experiment_id, sequence_order);

CREATE TABLE IF NOT EXISTS website_features (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    window_duration INTEGER NOT NULL,
    feature_version TEXT NOT NULL,
    probe_count INTEGER NOT NULL DEFAULT 0,
    mean_dns_lookup_ms REAL,
    mean_tcp_connect_ms REAL,
    mean_tls_handshake_ms REAL,
    mean_ttfb_ms REAL,
    mean_download_ms REAL,
    mean_total_time_ms REAL,
    p50_total_time_ms REAL,
    p95_total_time_ms REAL,
    p99_total_time_ms REAL,
    min_total_time_ms REAL,
    max_total_time_ms REAL,
    std_total_time_ms REAL,
    successful_probe_count INTEGER NOT NULL DEFAULT 0,
    failed_probe_count INTEGER NOT NULL DEFAULT 0,
    success_rate REAL,
    failure_rate REAL,
    http_4xx_count INTEGER NOT NULL DEFAULT 0,
    http_5xx_count INTEGER NOT NULL DEFAULT 0,
    http_error_rate REAL,
    timeout_count INTEGER NOT NULL DEFAULT 0,
    connection_failure_count INTEGER NOT NULL DEFAULT 0,
    min_ssl_expiry_days INTEGER,
    avg_ssl_expiry_days REAL,
    ssl_anomaly_count INTEGER NOT NULL DEFAULT 0,
    dns_failure_count INTEGER NOT NULL DEFAULT 0,
    rolling_stats TEXT NOT NULL DEFAULT '{}',
    rolling_mean_latency_ms REAL,
    rolling_std_latency_ms REAL,
    rolling_median_latency_ms REAL,
    rolling_p95_latency_ms REAL,
    rolling_min_latency_ms REAL,
    rolling_max_latency_ms REAL,
    latency_diff_from_rolling_mean_ms REAL,
    latency_pct_change REAL,
    latency_diff_from_rolling_median_ms REAL,
    latency_rolling_zscore REAL,
    ewma_ttfb_ms REAL,
    ewma_total_time_ms REAL,
    ewma_failure_rate REAL,
    log_mean_ttfb_ms REAL,
    log_mean_total_time_ms REAL,
    log_p95_total_time_ms REAL,
    log_max_total_time_ms REAL,
    consecutive_latency_increases INTEGER NOT NULL DEFAULT 0,
    rolling_latency_increase_pct REAL,
    consecutive_failed_probes INTEGER NOT NULL DEFAULT 0,
    failure_rate_trend REAL,
    ground_truth_labels TEXT NOT NULL DEFAULT '[]',
    primary_ground_truth_label TEXT,
    is_anomalous INTEGER,
    created_at TEXT NOT NULL,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    UNIQUE (website_id, window_start, window_duration, feature_version)
);

CREATE INDEX IF NOT EXISTS idx_website_features_lookup
ON website_features(website_id, window_duration, window_start);

CREATE TABLE IF NOT EXISTS anomaly_detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    window_duration INTEGER NOT NULL DEFAULT 60,
    is_anomaly INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'NONE',
    detection_method TEXT NOT NULL,
    anomaly_score REAL,
    detected_metrics TEXT NOT NULL DEFAULT '[]',
    explanation TEXT,
    model_version TEXT NOT NULL DEFAULT 'rule-v1',
    detector_metadata TEXT NOT NULL DEFAULT '{}',
    detected_at TEXT NOT NULL,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    UNIQUE (website_id, window_start, window_duration, detection_method, model_version)
);

CREATE INDEX IF NOT EXISTS idx_anomaly_detections_lookup
ON anomaly_detections(website_id, window_duration, window_start);

CREATE INDEX IF NOT EXISTS idx_anomaly_detections_flag
ON anomaly_detections(is_anomaly, severity, detected_at);

CREATE TABLE IF NOT EXISTS anomaly_models (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_id TEXT UNIQUE NOT NULL,
    model_type TEXT NOT NULL DEFAULT 'isolation_forest',
    model_version TEXT NOT NULL,
    website_id INTEGER,
    feature_version TEXT NOT NULL,
    feature_columns TEXT NOT NULL DEFAULT '[]',
    preprocessing_config TEXT NOT NULL DEFAULT '{}',
    hyperparameters TEXT NOT NULL DEFAULT '{}',
    training_sample_count INTEGER NOT NULL DEFAULT 0,
    training_start_time TEXT,
    training_end_time TEXT,
    artifact_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'READY',
    is_active INTEGER NOT NULL DEFAULT 1,
    trained_at TEXT NOT NULL,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_anomaly_models_active
ON anomaly_models(model_type, website_id, is_active);

CREATE TABLE IF NOT EXISTS evaluation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_uuid TEXT UNIQUE NOT NULL,
    experiment_name TEXT NOT NULL,
    mlflow_run_id TEXT,
    detection_method TEXT NOT NULL,
    model_version TEXT NOT NULL DEFAULT 'v1',
    feature_version TEXT NOT NULL DEFAULT '1.0.0',
    dataset_start TEXT,
    dataset_end TEXT,
    training_period TEXT NOT NULL DEFAULT '{}',
    evaluation_period TEXT NOT NULL DEFAULT '{}',
    parameters TEXT NOT NULL DEFAULT '{}',
    evaluation_config TEXT NOT NULL DEFAULT '{}',
    git_commit_hash TEXT,
    status TEXT NOT NULL DEFAULT 'RUNNING',
    error_message TEXT,
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_evaluation_runs_method_started
ON evaluation_runs(detection_method, started_at);

CREATE TABLE IF NOT EXISTS evaluation_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evaluation_run_id INTEGER NOT NULL,
    metric_name TEXT NOT NULL,
    metric_value REAL,
    metric_category TEXT NOT NULL DEFAULT 'classification',
    fault_category TEXT NOT NULL DEFAULT 'ALL',
    created_at TEXT NOT NULL,
    FOREIGN KEY (evaluation_run_id) REFERENCES evaluation_runs(id) ON DELETE CASCADE,
    UNIQUE (evaluation_run_id, metric_name, metric_category, fault_category)
);

CREATE INDEX IF NOT EXISTS idx_evaluation_metrics_run
ON evaluation_metrics(evaluation_run_id, fault_category);

CREATE TABLE IF NOT EXISTS alert_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT,
    rule_type TEXT NOT NULL,
    condition_config TEXT NOT NULL DEFAULT '{}',
    severity TEXT NOT NULL DEFAULT 'MEDIUM',
    enabled INTEGER NOT NULL DEFAULT 1,
    website_id INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT UNIQUE NOT NULL,
    website_id INTEGER NOT NULL,
    alert_category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL DEFAULT 'MEDIUM',
    status TEXT NOT NULL DEFAULT 'OPEN',
    primary_detection_method TEXT NOT NULL,
    affected_metrics TEXT NOT NULL DEFAULT '[]',
    first_detected_at TEXT NOT NULL,
    last_detected_at TEXT NOT NULL,
    acknowledged_at TEXT,
    resolved_at TEXT,
    last_notified_at TEXT,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incidents_site_cat_status
ON incidents(website_id, alert_category, status);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER NOT NULL,
    incident_id INTEGER,
    anomaly_detection_id INTEGER,
    rule_id INTEGER,
    window_start TEXT,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL DEFAULT 'MEDIUM',
    status TEXT NOT NULL DEFAULT 'CONFIRMED',
    detection_method TEXT NOT NULL,
    metric_details TEXT NOT NULL DEFAULT '{}',
    contributing_observations TEXT NOT NULL DEFAULT '[]',
    is_suppressed INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE SET NULL,
    FOREIGN KEY (anomaly_detection_id) REFERENCES anomaly_detections(id) ON DELETE CASCADE,
    FOREIGN KEY (rule_id) REFERENCES alert_rules(id) ON DELETE SET NULL,
    UNIQUE (website_id, anomaly_detection_id, rule_id)
);

CREATE TABLE IF NOT EXISTS incident_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT,
    event_metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incident_events_incident
ON incident_events(incident_id, created_at);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER,
    incident_id INTEGER,
    channel TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    dedup_key TEXT UNIQUE,
    is_read INTEGER NOT NULL DEFAULT 0,
    read_at TEXT,
    sent_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notification_preferences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    website_id INTEGER,
    channel TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    min_severity TEXT NOT NULL DEFAULT 'LOW',
    notify_on_recovery INTEGER NOT NULL DEFAULT 1,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    UNIQUE (website_id, channel)
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    hashed_password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'USER',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    jti TEXT UNIQUE NOT NULL,
    token_type TEXT NOT NULL DEFAULT 'access',
    user_id INTEGER,
    expires_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT,
    user_id INTEGER,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    status_code INTEGER NOT NULL DEFAULT 200,
    ip_address TEXT,
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
"""


def get_db_path(custom_path: Path | str | None = None) -> Path:
    """Resolve database location."""
    if custom_path is not None:
        return Path(custom_path)
    return config.DB_PATH


def init_db(db_path: Path | str | None = None) -> Path:
    """Initialize database schema, tables, and indexes."""
    target_path = get_db_path(db_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(target_path) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(SCHEMA_SQL)
        conn.commit()

    return target_path


@contextmanager
def get_db(
    db_path: Path | str | None = None,
) -> Generator[sqlite3.Connection, None, None]:
    """Context manager yielding SQLite connection configured with row factory."""
    target_path = get_db_path(db_path)
    conn = sqlite3.connect(target_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def save_check_result(
    website_id: int,
    result: WebsiteCheckResult | Any,
    db_path: Path | str | None = None,
) -> int:
    """Persist an individual monitoring check result to SQLite.

    Args:
        website_id: Foreign key ID of registered website.
        result: WebsiteCheckResult or ProbeResult object.
        db_path: Optional custom database path.

    Returns:
        Generated primary key check ID.
    """
    http_code = getattr(
        result, "http_status", getattr(result, "http_status_code", None)
    )
    is_up_int = 1 if getattr(result, "is_up", result.status == "UP") else 0
    total_time = getattr(
        result, "total_time_ms", getattr(result, "response_time_ms", 0.0)
    )
    dns_time = getattr(result, "dns_lookup_ms", getattr(result, "dns_time_ms", 0.0))
    ssl_days = getattr(
        result, "ssl_expiry_days", getattr(result, "ssl_days_remaining", None)
    )
    dns_succ = 1 if getattr(result, "dns_success", True) else 0
    is_succ = 1 if getattr(result, "is_success", is_up_int == 1) else 0
    err_type = getattr(result, "error_type", None)

    query = """
    INSERT INTO monitoring_checks (
        website_id, timestamp, is_up, status, http_status_code,
        response_time_ms, ttfb_ms, dns_time_ms, ssl_valid,
        ssl_expiry_date, ssl_days_remaining, response_size_bytes,
        redirect_count, resolved_ip, error_message,
        dns_lookup_ms, tcp_connect_ms, tls_handshake_ms, download_ms,
        total_time_ms, http_status, ssl_expiry_days, dns_success,
        is_success, error_type
    ) VALUES (
        ?, ?, ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?
    );
    """
    with get_db(db_path) as conn:
        cursor = conn.execute(
            query,
            (
                website_id,
                result.timestamp,
                is_up_int,
                result.status,
                http_code,
                total_time or 0.0,
                result.ttfb_ms or 0.0,
                dns_time or 0.0,
                None if result.ssl_valid is None else (1 if result.ssl_valid else 0),
                result.ssl_expiry_date,
                ssl_days,
                result.response_size_bytes or 0,
                result.redirect_count or 0,
                result.resolved_ip,
                result.error_message,
                dns_time,
                getattr(result, "tcp_connect_ms", None),
                getattr(result, "tls_handshake_ms", None),
                getattr(result, "download_ms", None),
                total_time,
                http_code,
                ssl_days,
                dns_succ,
                is_succ,
                err_type,
            ),
        )
        rowid = cursor.lastrowid or 0
        try:
            query_results = query.replace("monitoring_checks", "monitoring_results", 1)
            conn.execute(
                query_results,
                (
                    website_id,
                    result.timestamp,
                    is_up_int,
                    result.status,
                    http_code,
                    total_time or 0.0,
                    result.ttfb_ms or 0.0,
                    dns_time or 0.0,
                    (
                        None
                        if result.ssl_valid is None
                        else (1 if result.ssl_valid else 0)
                    ),
                    result.ssl_expiry_date,
                    ssl_days,
                    result.response_size_bytes or 0,
                    result.redirect_count or 0,
                    result.resolved_ip,
                    result.error_message,
                    dns_time,
                    getattr(result, "tcp_connect_ms", None),
                    getattr(result, "tls_handshake_ms", None),
                    getattr(result, "download_ms", None),
                    total_time,
                    http_code,
                    ssl_days,
                    dns_succ,
                    is_succ,
                    err_type,
                ),
            )
        except Exception:
            pass
        return rowid


def get_recent_checks(
    website_id: int,
    limit: int = 50,
    db_path: Path | str | None = None,
) -> list[dict]:
    """Retrieve recent check records for a website in reverse chronological order."""
    query = """
    SELECT * FROM monitoring_checks
    WHERE website_id = ?
    ORDER BY timestamp DESC
    LIMIT ?;
    """
    with get_db(db_path) as conn:
        rows = conn.execute(query, (website_id, limit)).fetchall()
        return [dict(r) for r in rows]


def get_aggregate_stats(
    website_id: int,
    limit: int = 100,
    db_path: Path | str | None = None,
) -> dict:
    """Compute uptime percentage, error rate, and average latency over recent checks."""
    query = """
    SELECT
        COUNT(*) as total_checks,
        SUM(is_up) as up_checks,
        AVG(response_time_ms) as avg_response_time_ms,
        AVG(ttfb_ms) as avg_ttfb_ms,
        AVG(dns_time_ms) as avg_dns_time_ms,
        MIN(response_time_ms) as min_response_time_ms,
        MAX(response_time_ms) as max_response_time_ms
    FROM (
        SELECT is_up, response_time_ms, ttfb_ms, dns_time_ms
        FROM monitoring_checks
        WHERE website_id = ?
        ORDER BY timestamp DESC
        LIMIT ?
    );
    """
    with get_db(db_path) as conn:
        row = conn.execute(query, (website_id, limit)).fetchone()
        if not row or row["total_checks"] == 0:
            return {
                "total_checks": 0,
                "uptime_percentage": 0.0,
                "error_rate_percentage": 0.0,
                "avg_response_time_ms": 0.0,
                "avg_ttfb_ms": 0.0,
                "avg_dns_time_ms": 0.0,
            }

        total = row["total_checks"]
        up = row["up_checks"] or 0
        uptime_pct = round((up / total) * 100, 2)
        error_rate_pct = round(((total - up) / total) * 100, 2)

        return {
            "total_checks": total,
            "uptime_percentage": uptime_pct,
            "error_rate_percentage": error_rate_pct,
            "avg_response_time_ms": round(row["avg_response_time_ms"] or 0.0, 2),
            "avg_ttfb_ms": round(row["avg_ttfb_ms"] or 0.0, 2),
            "avg_dns_time_ms": round(row["avg_dns_time_ms"] or 0.0, 2),
            "min_response_time_ms": round(row["min_response_time_ms"] or 0.0, 2),
            "max_response_time_ms": round(row["max_response_time_ms"] or 0.0, 2),
        }
