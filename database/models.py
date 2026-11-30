"""SQLAlchemy Declarative Models for Universal Website Monitoring.

Provides models for registered websites and time-series monitoring check results
compatible with both SQLite and TimescaleDB / PostgreSQL.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class UTCDateTime(TypeDecorator):
    """DateTime type that accepts both datetime instances and ISO-formatted strings,
    ensuring all values are UTC-aware and compatible with PostgreSQL TIMESTAMPTZ
    and SQLite DATETIME.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if isinstance(value, str):
            clean_str = value.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_str)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return value

    def process_result_value(self, value: Any, dialect: Any) -> datetime | None:
        if value is not None and isinstance(value, datetime) and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


class Website(Base):
    """Monitored website record."""

    __tablename__ = "websites"

    id = Column(Integer, primary_key=True, autoincrement=True)
    url = Column(String(2048), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=True)
    check_interval = Column(Integer, nullable=False, default=60)
    is_active = Column(Boolean, nullable=False, default=True)
    owner_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # One-to-many relationship with monitoring results, cascading delete
    results = relationship(
        "MonitoringResult",
        back_populates="website",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def to_dict(self) -> dict[str, Any]:
        """Convert website model to dictionary representation."""
        created = (
            self.created_at.isoformat()
            if isinstance(self.created_at, datetime)
            else str(self.created_at)
        )
        updated = (
            self.updated_at.isoformat()
            if isinstance(self.updated_at, datetime)
            else str(self.updated_at)
        )
        return {
            "id": self.id,
            "url": self.url,
            "name": self.name,
            "check_interval": self.check_interval,
            "is_active": bool(self.is_active),
            "created_at": created,
            "updated_at": updated,
        }


class MonitoringResult(Base):
    """Telemetry observations and timing metrics from an individual probe.

    Configured for TimescaleDB hypertable partitioning along the timestamp column.
    """

    __tablename__ = "monitoring_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    timestamp = Column(
        UTCDateTime,
        nullable=False,
        index=True,
        default=lambda: datetime.now(timezone.utc),
    )

    # Core Phase 2 & 3 timing measurements (in ms, NULL when unperformed)
    dns_lookup_ms = Column(Float, nullable=True)
    tcp_connect_ms = Column(Float, nullable=True)
    tls_handshake_ms = Column(Float, nullable=True)
    ttfb_ms = Column(Float, nullable=True)
    download_ms = Column(Float, nullable=True)
    total_time_ms = Column(Float, nullable=True)

    # HTTP & Payload telemetry
    http_status = Column(Integer, nullable=True)
    response_size_bytes = Column(Integer, nullable=True, default=0)
    redirect_count = Column(Integer, nullable=False, default=0)

    # SSL telemetry
    ssl_expiry_days = Column(Integer, nullable=True)
    ssl_valid = Column(Integer, nullable=True)  # 1 for True, 0 for False, NULL for HTTP
    ssl_expiry_date = Column(String(50), nullable=True)

    # Status & diagnostics
    dns_success = Column(Boolean, nullable=False, default=False)
    is_success = Column(Boolean, nullable=False, default=False)
    error_type = Column(String(100), nullable=True)
    error_message = Column(Text, nullable=True)
    resolved_ip = Column(String(100), nullable=True)

    # Phase 1 backward-compatibility columns
    is_up = Column(Integer, nullable=False, default=1)
    status = Column(String(20), nullable=False, default="UP")
    http_status_code = Column(Integer, nullable=True)
    response_time_ms = Column(Float, nullable=False, default=0.0)
    dns_time_ms = Column(Float, nullable=False, default=0.0)
    ssl_days_remaining = Column(Integer, nullable=True)

    website = relationship("Website", back_populates="results")

    __table_args__ = (
        Index("idx_monitoring_results_website_timestamp", "website_id", "timestamp"),
    )

    def to_dict(self) -> dict[str, Any]:
        """Convert monitoring result to dictionary representation."""
        ts = (
            self.timestamp.isoformat()
            if isinstance(self.timestamp, datetime)
            else str(self.timestamp)
        )
        return {
            "id": self.id,
            "website_id": self.website_id,
            "timestamp": ts,
            "dns_lookup_ms": self.dns_lookup_ms,
            "tcp_connect_ms": self.tcp_connect_ms,
            "tls_handshake_ms": self.tls_handshake_ms,
            "ttfb_ms": self.ttfb_ms,
            "download_ms": self.download_ms,
            "total_time_ms": self.total_time_ms,
            "http_status": self.http_status,
            "response_size_bytes": self.response_size_bytes or 0,
            "redirect_count": self.redirect_count,
            "ssl_expiry_days": self.ssl_expiry_days,
            "ssl_valid": bool(self.ssl_valid) if self.ssl_valid is not None else None,
            "ssl_expiry_date": self.ssl_expiry_date,
            "dns_success": bool(self.dns_success),
            "is_success": bool(self.is_success),
            "error_type": self.error_type,
            "error_message": self.error_message,
            "resolved_ip": self.resolved_ip,
            # Phase 1 aliases
            "is_up": bool(self.is_up),
            "status": self.status,
            "http_status_code": self.http_status_code,
            "response_time_ms": self.response_time_ms,
            "dns_time_ms": self.dns_time_ms,
            "ssl_days_remaining": self.ssl_days_remaining,
        }


# Backward-compatible alias
MonitoringCheck = MonitoringResult


def _format_dt(value: Any) -> str | None:
    """Format a datetime or string timestamp safely to ISO 8601."""
    if value is None:
        return None
    return value.isoformat() if isinstance(value, datetime) else str(value)


class ChaosExperiment(Base):
    """Controlled chaos experiment definition and lifecycle tracking."""

    __tablename__ = "chaos_experiments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_url = Column(String(2048), nullable=False)
    scenario_name = Column(String(100), nullable=True, index=True)
    status = Column(String(32), nullable=False, default="PENDING", index=True)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    planned_start_time = Column(UTCDateTime, nullable=False, index=True)
    planned_end_time = Column(UTCDateTime, nullable=False, index=True)
    actual_start_time = Column(UTCDateTime, nullable=True)
    actual_end_time = Column(UTCDateTime, nullable=True)
    error_message = Column(Text, nullable=True)

    website = relationship("Website")
    events = relationship(
        "ChaosEvent",
        back_populates="experiment",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="ChaosEvent.sequence_order",
    )

    def to_dict(self, include_events: bool = True) -> dict[str, Any]:
        """Serialize experiment metadata and optional child fault events."""
        data: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "website_id": self.website_id,
            "target_url": self.target_url,
            "scenario_name": self.scenario_name,
            "status": self.status,
            "created_at": _format_dt(self.created_at),
            "planned_start_time": _format_dt(self.planned_start_time),
            "planned_end_time": _format_dt(self.planned_end_time),
            "actual_start_time": _format_dt(self.actual_start_time),
            "actual_end_time": _format_dt(self.actual_end_time),
            "error_message": self.error_message,
        }
        if include_events:
            data["events"] = [ev.to_dict() for ev in (self.events or [])]
        return data


class ChaosEvent(Base):
    """Individual fault injection event and ML ground-truth anomaly label."""

    __tablename__ = "chaos_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    fault_uuid = Column(String(36), unique=True, nullable=False, index=True)
    experiment_id = Column(
        Integer,
        ForeignKey("chaos_experiments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_url = Column(String(2048), nullable=False)
    fault_type = Column(String(64), nullable=False, index=True)
    fault_parameters = Column(JSON, nullable=False, default=dict)
    sequence_order = Column(Integer, nullable=False, default=0)

    scheduled_start_time = Column(UTCDateTime, nullable=False, index=True)
    scheduled_end_time = Column(UTCDateTime, nullable=False, index=True)
    actual_start_time = Column(UTCDateTime, nullable=True, index=True)
    actual_end_time = Column(UTCDateTime, nullable=True, index=True)

    status = Column(String(32), nullable=False, default="PENDING", index=True)
    ground_truth_label = Column(String(64), nullable=False, index=True)
    severity = Column(String(32), nullable=False, default="MEDIUM")
    error_message = Column(Text, nullable=True)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    experiment = relationship("ChaosExperiment", back_populates="events")
    website = relationship("Website")

    __table_args__ = (
        Index(
            "idx_chaos_events_website_actual_window",
            "website_id",
            "actual_start_time",
            "actual_end_time",
        ),
        Index(
            "idx_chaos_events_experiment_seq",
            "experiment_id",
            "sequence_order",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize fault event and ground-truth label fields."""
        return {
            "id": self.id,
            "fault_uuid": self.fault_uuid,
            "experiment_id": self.experiment_id,
            "website_id": self.website_id,
            "target_url": self.target_url,
            "fault_type": self.fault_type,
            "fault_parameters": self.fault_parameters or {},
            "sequence_order": self.sequence_order,
            "scheduled_start_time": _format_dt(self.scheduled_start_time),
            "scheduled_end_time": _format_dt(self.scheduled_end_time),
            "actual_start_time": _format_dt(self.actual_start_time),
            "actual_end_time": _format_dt(self.actual_end_time),
            "status": self.status,
            "ground_truth_label": self.ground_truth_label,
            "severity": self.severity,
            "error_message": self.error_message,
            "created_at": _format_dt(self.created_at),
        }


class WebsiteFeature(Base):
    """Engineered time-windowed ML features and aligned ground-truth metadata (Phase 5)."""

    __tablename__ = "website_features"

    id = Column(Integer, primary_key=True, autoincrement=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    window_start = Column(UTCDateTime, nullable=False, index=True)
    window_end = Column(UTCDateTime, nullable=False, index=True)
    window_duration = Column(Integer, nullable=False, index=True)
    feature_version = Column(String(32), nullable=False, index=True)
    probe_count = Column(Integer, nullable=False, default=0)

    # Latency features
    mean_dns_lookup_ms = Column(Float, nullable=True)
    mean_tcp_connect_ms = Column(Float, nullable=True)
    mean_tls_handshake_ms = Column(Float, nullable=True)
    mean_ttfb_ms = Column(Float, nullable=True)
    mean_download_ms = Column(Float, nullable=True)
    mean_total_time_ms = Column(Float, nullable=True)
    p50_total_time_ms = Column(Float, nullable=True)
    p95_total_time_ms = Column(Float, nullable=True)
    p99_total_time_ms = Column(Float, nullable=True)
    min_total_time_ms = Column(Float, nullable=True)
    max_total_time_ms = Column(Float, nullable=True)
    std_total_time_ms = Column(Float, nullable=True)

    # Availability features
    successful_probe_count = Column(Integer, nullable=False, default=0)
    failed_probe_count = Column(Integer, nullable=False, default=0)
    success_rate = Column(Float, nullable=True)
    failure_rate = Column(Float, nullable=True)
    http_4xx_count = Column(Integer, nullable=False, default=0)
    http_5xx_count = Column(Integer, nullable=False, default=0)
    http_error_rate = Column(Float, nullable=True)
    timeout_count = Column(Integer, nullable=False, default=0)
    connection_failure_count = Column(Integer, nullable=False, default=0)

    # SSL and DNS features
    min_ssl_expiry_days = Column(Integer, nullable=True)
    avg_ssl_expiry_days = Column(Float, nullable=True)
    ssl_anomaly_count = Column(Integer, nullable=False, default=0)
    dns_failure_count = Column(Integer, nullable=False, default=0)

    # Multi-horizon & primary rolling statistics
    rolling_stats = Column(JSON, nullable=False, default=dict)
    rolling_mean_latency_ms = Column(Float, nullable=True)
    rolling_std_latency_ms = Column(Float, nullable=True)
    rolling_median_latency_ms = Column(Float, nullable=True)
    rolling_p95_latency_ms = Column(Float, nullable=True)
    rolling_min_latency_ms = Column(Float, nullable=True)
    rolling_max_latency_ms = Column(Float, nullable=True)

    # Latency deviations
    latency_diff_from_rolling_mean_ms = Column(Float, nullable=True)
    latency_pct_change = Column(Float, nullable=True)
    latency_diff_from_rolling_median_ms = Column(Float, nullable=True)
    latency_rolling_zscore = Column(Float, nullable=True)

    # EWMA features
    ewma_ttfb_ms = Column(Float, nullable=True)
    ewma_total_time_ms = Column(Float, nullable=True)
    ewma_failure_rate = Column(Float, nullable=True)

    # Log-transformed features
    log_mean_ttfb_ms = Column(Float, nullable=True)
    log_mean_total_time_ms = Column(Float, nullable=True)
    log_p95_total_time_ms = Column(Float, nullable=True)
    log_max_total_time_ms = Column(Float, nullable=True)

    # Performance degradation features
    consecutive_latency_increases = Column(Integer, nullable=False, default=0)
    rolling_latency_increase_pct = Column(Float, nullable=True)
    consecutive_failed_probes = Column(Integer, nullable=False, default=0)
    failure_rate_trend = Column(Float, nullable=True)

    # Ground-truth labels metadata (NEVER used as ML model inputs)
    ground_truth_labels = Column(JSON, nullable=False, default=list)
    primary_ground_truth_label = Column(String(64), nullable=True, index=True)
    is_anomalous = Column(Boolean, nullable=True, index=True)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    website = relationship("Website")

    __table_args__ = (
        UniqueConstraint(
            "website_id",
            "window_start",
            "window_duration",
            "feature_version",
            name="uq_website_features_key",
        ),
        Index(
            "idx_website_features_lookup",
            "website_id",
            "window_duration",
            "window_start",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize full feature record including metadata and ground-truth labels."""
        return {
            "id": self.id,
            "website_id": self.website_id,
            "window_start": _format_dt(self.window_start),
            "window_end": _format_dt(self.window_end),
            "window_duration": self.window_duration,
            "feature_version": self.feature_version,
            "probe_count": self.probe_count,
            "mean_dns_lookup_ms": self.mean_dns_lookup_ms,
            "mean_tcp_connect_ms": self.mean_tcp_connect_ms,
            "mean_tls_handshake_ms": self.mean_tls_handshake_ms,
            "mean_ttfb_ms": self.mean_ttfb_ms,
            "mean_download_ms": self.mean_download_ms,
            "mean_total_time_ms": self.mean_total_time_ms,
            "p50_total_time_ms": self.p50_total_time_ms,
            "p95_total_time_ms": self.p95_total_time_ms,
            "p99_total_time_ms": self.p99_total_time_ms,
            "min_total_time_ms": self.min_total_time_ms,
            "max_total_time_ms": self.max_total_time_ms,
            "std_total_time_ms": self.std_total_time_ms,
            "successful_probe_count": self.successful_probe_count,
            "failed_probe_count": self.failed_probe_count,
            "success_rate": self.success_rate,
            "failure_rate": self.failure_rate,
            "http_4xx_count": self.http_4xx_count,
            "http_5xx_count": self.http_5xx_count,
            "http_error_rate": self.http_error_rate,
            "timeout_count": self.timeout_count,
            "connection_failure_count": self.connection_failure_count,
            "min_ssl_expiry_days": self.min_ssl_expiry_days,
            "avg_ssl_expiry_days": self.avg_ssl_expiry_days,
            "ssl_anomaly_count": self.ssl_anomaly_count,
            "dns_failure_count": self.dns_failure_count,
            "rolling_stats": self.rolling_stats or {},
            "rolling_mean_latency_ms": self.rolling_mean_latency_ms,
            "rolling_std_latency_ms": self.rolling_std_latency_ms,
            "rolling_median_latency_ms": self.rolling_median_latency_ms,
            "rolling_p95_latency_ms": self.rolling_p95_latency_ms,
            "rolling_min_latency_ms": self.rolling_min_latency_ms,
            "rolling_max_latency_ms": self.rolling_max_latency_ms,
            "latency_diff_from_rolling_mean_ms": self.latency_diff_from_rolling_mean_ms,
            "latency_pct_change": self.latency_pct_change,
            "latency_diff_from_rolling_median_ms": self.latency_diff_from_rolling_median_ms,
            "latency_rolling_zscore": self.latency_rolling_zscore,
            "ewma_ttfb_ms": self.ewma_ttfb_ms,
            "ewma_total_time_ms": self.ewma_total_time_ms,
            "ewma_failure_rate": self.ewma_failure_rate,
            "log_mean_ttfb_ms": self.log_mean_ttfb_ms,
            "log_mean_total_time_ms": self.log_mean_total_time_ms,
            "log_p95_total_time_ms": self.log_p95_total_time_ms,
            "log_max_total_time_ms": self.log_max_total_time_ms,
            "consecutive_latency_increases": self.consecutive_latency_increases,
            "rolling_latency_increase_pct": self.rolling_latency_increase_pct,
            "consecutive_failed_probes": self.consecutive_failed_probes,
            "failure_rate_trend": self.failure_rate_trend,
            "ground_truth_labels": self.ground_truth_labels or [],
            "primary_ground_truth_label": self.primary_ground_truth_label,
            "is_anomalous": self.is_anomalous,
            "created_at": _format_dt(self.created_at),
        }

    def to_ml_feature_vector(self) -> dict[str, float | int | None]:
        """Return ONLY permitted numeric ML features excluding labels, IDs, and timestamps."""
        from feature_engineering.feature_validation import extract_ml_feature_vector

        return extract_ml_feature_vector(self)


class AnomalyDetection(Base):
    """Persisted anomaly detection outcome per website, window, and detector (Phase 6)."""

    __tablename__ = "anomaly_detections"

    id = Column(Integer, primary_key=True, autoincrement=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    window_start = Column(UTCDateTime, nullable=False, index=True)
    window_end = Column(UTCDateTime, nullable=False)
    window_duration = Column(Integer, nullable=False, default=60)
    is_anomaly = Column(Boolean, nullable=False, default=False)
    severity = Column(String(16), nullable=False, default="NONE")
    detection_method = Column(String(64), nullable=False, index=True)
    anomaly_score = Column(Float, nullable=True)
    detected_metrics = Column(JSON, nullable=False, default=list)
    explanation = Column(Text, nullable=True)
    model_version = Column(String(64), nullable=False, default="rule-v1")
    detector_metadata = Column(JSON, nullable=False, default=dict)
    detected_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    website = relationship("Website")

    __table_args__ = (
        UniqueConstraint(
            "website_id",
            "window_start",
            "window_duration",
            "detection_method",
            "model_version",
            name="uq_anomaly_site_win_method_ver",
        ),
        Index(
            "idx_anomaly_detections_lookup",
            "website_id",
            "window_duration",
            "window_start",
        ),
        Index(
            "idx_anomaly_detections_flag",
            "is_anomaly",
            "severity",
            "detected_at",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize AnomalyDetection into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "website_id": self.website_id,
            "window_start": _format_dt(self.window_start),
            "window_end": _format_dt(self.window_end),
            "window_duration": self.window_duration,
            "is_anomaly": bool(self.is_anomaly),
            "severity": self.severity,
            "detection_method": self.detection_method,
            "anomaly_score": self.anomaly_score,
            "detected_metrics": self.detected_metrics or [],
            "explanation": self.explanation,
            "model_version": self.model_version,
            "detector_metadata": self.detector_metadata or {},
            "detected_at": _format_dt(self.detected_at),
        }


class AnomalyModelMetadata(Base):
    """Persisted metadata and artifact registry for trained ML anomaly models (Phase 6)."""

    __tablename__ = "anomaly_models"

    id = Column(Integer, primary_key=True, autoincrement=True)
    model_id = Column(String(64), unique=True, nullable=False, index=True)
    model_type = Column(String(64), nullable=False, default="isolation_forest")
    model_version = Column(String(64), nullable=False)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    feature_version = Column(String(32), nullable=False)
    feature_columns = Column(JSON, nullable=False, default=list)
    preprocessing_config = Column(JSON, nullable=False, default=dict)
    hyperparameters = Column(JSON, nullable=False, default=dict)
    training_sample_count = Column(Integer, nullable=False, default=0)
    training_start_time = Column(UTCDateTime, nullable=True)
    training_end_time = Column(UTCDateTime, nullable=True)
    artifact_path = Column(String(512), nullable=False)
    status = Column(String(32), nullable=False, default="READY")
    is_active = Column(Boolean, nullable=False, default=True)
    trained_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    website = relationship("Website")

    __table_args__ = (
        Index(
            "idx_anomaly_models_active",
            "model_type",
            "website_id",
            "is_active",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize AnomalyModelMetadata into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "model_id": self.model_id,
            "model_type": self.model_type,
            "model_version": self.model_version,
            "website_id": self.website_id,
            "feature_version": self.feature_version,
            "feature_columns": self.feature_columns or [],
            "preprocessing_config": self.preprocessing_config or {},
            "hyperparameters": self.hyperparameters or {},
            "training_sample_count": self.training_sample_count,
            "training_start_time": _format_dt(self.training_start_time),
            "training_end_time": _format_dt(self.training_end_time),
            "artifact_path": self.artifact_path,
            "status": self.status,
            "is_active": bool(self.is_active),
            "trained_at": _format_dt(self.trained_at),
        }


class EvaluationRun(Base):
    """Persisted evaluation and experiment run metadata (Phase 7)."""

    __tablename__ = "evaluation_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_uuid = Column(String(64), unique=True, nullable=False, index=True)
    experiment_name = Column(String(128), nullable=False, index=True)
    mlflow_run_id = Column(String(64), nullable=True, index=True)
    detection_method = Column(String(64), nullable=False, index=True)
    model_version = Column(String(64), nullable=False, default="v1")
    feature_version = Column(String(32), nullable=False, default="1.0.0")
    dataset_start = Column(UTCDateTime, nullable=True)
    dataset_end = Column(UTCDateTime, nullable=True)
    training_period = Column(JSON, nullable=False, default=dict)
    evaluation_period = Column(JSON, nullable=False, default=dict)
    parameters = Column(JSON, nullable=False, default=dict)
    evaluation_config = Column(JSON, nullable=False, default=dict)
    git_commit_hash = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="RUNNING", index=True)
    error_message = Column(Text, nullable=True)
    started_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    completed_at = Column(UTCDateTime, nullable=True)

    metrics = relationship(
        "EvaluationMetric",
        back_populates="evaluation_run",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    __table_args__ = (
        Index(
            "idx_evaluation_runs_method_started",
            "detection_method",
            "started_at",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize EvaluationRun into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "run_uuid": self.run_uuid,
            "experiment_name": self.experiment_name,
            "mlflow_run_id": self.mlflow_run_id,
            "detection_method": self.detection_method,
            "model_version": self.model_version,
            "feature_version": self.feature_version,
            "dataset_start": _format_dt(self.dataset_start),
            "dataset_end": _format_dt(self.dataset_end),
            "training_period": self.training_period or {},
            "evaluation_period": self.evaluation_period or {},
            "parameters": self.parameters or {},
            "evaluation_config": self.evaluation_config or {},
            "git_commit_hash": self.git_commit_hash,
            "status": self.status,
            "error_message": self.error_message,
            "started_at": _format_dt(self.started_at),
            "completed_at": _format_dt(self.completed_at),
        }


class EvaluationMetric(Base):
    """Persisted classification, operational, and per-category evaluation metrics (Phase 7)."""

    __tablename__ = "evaluation_metrics"

    id = Column(Integer, primary_key=True, autoincrement=True)
    evaluation_run_id = Column(
        Integer,
        ForeignKey("evaluation_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    metric_name = Column(String(128), nullable=False, index=True)
    metric_value = Column(Float, nullable=True)
    metric_category = Column(String(32), nullable=False, default="classification")
    fault_category = Column(String(64), nullable=False, default="ALL", index=True)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    evaluation_run = relationship("EvaluationRun", back_populates="metrics")

    __table_args__ = (
        UniqueConstraint(
            "evaluation_run_id",
            "metric_name",
            "metric_category",
            "fault_category",
            name="uq_eval_metric_run_name_cat_fault",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize EvaluationMetric into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "evaluation_run_id": self.evaluation_run_id,
            "metric_name": self.metric_name,
            "metric_value": self.metric_value,
            "metric_category": self.metric_category,
            "fault_category": self.fault_category,
            "created_at": _format_dt(self.created_at),
        }


class AlertRule(Base):
    """Configurable alert rule for availability, performance, SSL, and ML anomalies (Phase 8)."""

    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    rule_type = Column(String(32), nullable=False, index=True)
    condition_config = Column(JSON, nullable=False, default=dict)
    severity = Column(String(16), nullable=False, default="MEDIUM")
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    website = relationship("Website")

    def to_dict(self) -> dict[str, Any]:
        """Serialize AlertRule into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "rule_type": self.rule_type,
            "condition_config": self.condition_config or {},
            "severity": self.severity,
            "enabled": bool(self.enabled),
            "website_id": self.website_id,
            "created_at": _format_dt(self.created_at),
            "updated_at": _format_dt(self.updated_at),
        }


class Incident(Base):
    """Operational incident grouping related confirmed alerts (Phase 8)."""

    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), unique=True, nullable=False, index=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    alert_category = Column(String(32), nullable=False, index=True)
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(16), nullable=False, default="MEDIUM", index=True)
    status = Column(String(32), nullable=False, default="OPEN", index=True)
    primary_detection_method = Column(String(64), nullable=False)
    affected_metrics = Column(JSON, nullable=False, default=list)
    first_detected_at = Column(UTCDateTime, nullable=False)
    last_detected_at = Column(UTCDateTime, nullable=False)
    acknowledged_at = Column(UTCDateTime, nullable=True)
    resolved_at = Column(UTCDateTime, nullable=True)
    last_notified_at = Column(UTCDateTime, nullable=True)
    occurrence_count = Column(Integer, nullable=False, default=1)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    website = relationship("Website")
    alerts = relationship("Alert", back_populates="incident")
    events = relationship(
        "IncidentEvent",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEvent.created_at",
    )

    __table_args__ = (
        Index(
            "idx_incidents_site_cat_status",
            "website_id",
            "alert_category",
            "status",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize Incident into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "website_id": self.website_id,
            "alert_category": self.alert_category,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "status": self.status,
            "primary_detection_method": self.primary_detection_method,
            "affected_metrics": self.affected_metrics or [],
            "first_detected_at": _format_dt(self.first_detected_at),
            "last_detected_at": _format_dt(self.last_detected_at),
            "acknowledged_at": _format_dt(self.acknowledged_at),
            "resolved_at": _format_dt(self.resolved_at),
            "last_notified_at": _format_dt(self.last_notified_at),
            "occurrence_count": self.occurrence_count,
            "created_at": _format_dt(self.created_at),
            "updated_at": _format_dt(self.updated_at),
        }


class Alert(Base):
    """Confirmed or suppressed operational alert linked to an Incident (Phase 8)."""

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    anomaly_detection_id = Column(
        Integer,
        ForeignKey("anomaly_detections.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    rule_id = Column(
        Integer,
        ForeignKey("alert_rules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    window_start = Column(UTCDateTime, nullable=True, index=True)
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(16), nullable=False, default="MEDIUM", index=True)
    status = Column(String(32), nullable=False, default="CONFIRMED", index=True)
    detection_method = Column(String(64), nullable=False)
    metric_details = Column(JSON, nullable=False, default=dict)
    contributing_observations = Column(JSON, nullable=False, default=list)
    is_suppressed = Column(Boolean, nullable=False, default=False, index=True)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    website = relationship("Website")
    incident = relationship("Incident", back_populates="alerts")
    rule = relationship("AlertRule")

    __table_args__ = (
        UniqueConstraint(
            "website_id",
            "anomaly_detection_id",
            "rule_id",
            name="uq_alerts_site_det_rule",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize Alert into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "website_id": self.website_id,
            "incident_id": self.incident_id,
            "anomaly_detection_id": self.anomaly_detection_id,
            "rule_id": self.rule_id,
            "window_start": _format_dt(self.window_start),
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "status": self.status,
            "detection_method": self.detection_method,
            "metric_details": self.metric_details or {},
            "contributing_observations": self.contributing_observations or [],
            "is_suppressed": bool(self.is_suppressed),
            "created_at": _format_dt(self.created_at),
        }


class IncidentEvent(Base):
    """Audit trail of lifecycle transitions on an Incident (Phase 8)."""

    __tablename__ = "incident_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type = Column(String(32), nullable=False, index=True)
    description = Column(Text, nullable=True)
    event_metadata = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    incident = relationship("Incident", back_populates="events")

    def to_dict(self) -> dict[str, Any]:
        """Serialize IncidentEvent into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "event_type": self.event_type,
            "description": self.description,
            "metadata": self.event_metadata or {},
            "created_at": _format_dt(self.created_at),
        }


class Notification(Base):
    """Persisted notification delivery & in-app inbox record (Phase 8)."""

    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alert_id = Column(
        Integer,
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    channel = Column(String(32), nullable=False, index=True)
    recipient = Column(String(256), nullable=False)
    subject = Column(String(256), nullable=False)
    message = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="PENDING", index=True)
    attempt_count = Column(Integer, nullable=False, default=0)
    last_error = Column(Text, nullable=True)
    dedup_key = Column(String(128), unique=True, nullable=True, index=True)
    is_read = Column(Boolean, nullable=False, default=False, index=True)
    read_at = Column(UTCDateTime, nullable=True)
    sent_at = Column(UTCDateTime, nullable=True)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize Notification into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "alert_id": self.alert_id,
            "incident_id": self.incident_id,
            "channel": self.channel,
            "recipient": self.recipient,
            "subject": self.subject,
            "message": self.message,
            "status": self.status,
            "attempt_count": self.attempt_count,
            "last_error": self.last_error,
            "dedup_key": self.dedup_key,
            "is_read": bool(self.is_read),
            "read_at": _format_dt(self.read_at),
            "sent_at": _format_dt(self.sent_at),
            "created_at": _format_dt(self.created_at),
        }


class NotificationPreference(Base):
    """Per-website or global channel notification preferences (Phase 8)."""

    __tablename__ = "notification_preferences"

    id = Column(Integer, primary_key=True, autoincrement=True)
    website_id = Column(
        Integer,
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    channel = Column(String(32), nullable=False)
    enabled = Column(Boolean, nullable=False, default=True)
    min_severity = Column(String(16), nullable=False, default="LOW")
    notify_on_recovery = Column(Boolean, nullable=False, default=True)
    cooldown_seconds = Column(Integer, nullable=False, default=300)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        UniqueConstraint(
            "website_id",
            "channel",
            name="uq_notif_pref_site_channel",
        ),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize NotificationPreference into a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "website_id": self.website_id,
            "channel": self.channel,
            "enabled": bool(self.enabled),
            "min_severity": self.min_severity,
            "notify_on_recovery": bool(self.notify_on_recovery),
            "cooldown_seconds": self.cooldown_seconds,
            "created_at": _format_dt(self.created_at),
            "updated_at": _format_dt(self.updated_at),
        }


class User(Base):
    """Platform user account for OAuth2/JWT authentication and RBAC (Phase 9)."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(512), nullable=False)
    role = Column(String(16), nullable=False, default="USER", index=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize User safely without ever returning hashed_password."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "is_active": bool(self.is_active),
            "created_at": _format_dt(self.created_at),
            "updated_at": _format_dt(self.updated_at),
        }


class RevokedToken(Base):
    """Revoked JWT token JTI records for logout and token invalidation (Phase 9)."""

    __tablename__ = "revoked_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    jti = Column(String(64), unique=True, nullable=False, index=True)
    token_type = Column(String(16), nullable=False, default="access")
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    expires_at = Column(UTCDateTime, nullable=False)
    revoked_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


class AuditLog(Base):
    """Security and administrative action audit log (Phase 9)."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    request_id = Column(String(64), nullable=True, index=True)
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=True)
    status_code = Column(Integer, nullable=False, default=200)
    ip_address = Column(String(64), nullable=True)
    details = Column(JSON, nullable=False, default=dict)
    created_at = Column(
        UTCDateTime,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
