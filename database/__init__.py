"""Database Package for Website Monitoring.

Provides persistent SQLite and TimescaleDB / PostgreSQL storage,
SQLAlchemy ORM models, and the MonitoringRepository abstraction.
"""

from database.connection import (
    close_async_engine,
    create_async_db_engine,
    get_async_session,
    init_async_db,
    validate_connection,
)
from database.db import (
    get_aggregate_stats,
    get_db,
    get_recent_checks,
    init_db,
    save_check_result,
)
from database.chaos_repository import (
    ChaosEventNotFoundError,
    ChaosRepository,
    ChaosStateError,
    ExperimentNotFoundError,
)
from database.feature_repository import FeatureRepository
from database.models import (
    Alert,
    AlertRule,
    AnomalyDetection,
    AnomalyModelMetadata,
    AuditLog,
    Base,
    ChaosEvent,
    ChaosExperiment,
    EvaluationMetric,
    EvaluationRun,
    Incident,
    IncidentEvent,
    MonitoringResult,
    Notification,
    NotificationPreference,
    RevokedToken,
    User,
    Website,
    WebsiteFeature,
)
from database.repository import (
    AsyncMonitoringRepository,
    MonitoringRepository,
    WebsiteAlreadyExistsError,
    WebsiteNotFoundError,
)
from database.timescale import (
    apply_timescaledb_setup,
    get_continuous_aggregates_sql,
    get_hypertable_sql,
    get_retention_and_compression_sql,
    is_timescaledb_available,
)

__all__ = [
    "Base",
    "Website",
    "MonitoringResult",
    "ChaosExperiment",
    "ChaosEvent",
    "WebsiteFeature",
    "AnomalyDetection",
    "AnomalyModelMetadata",
    "EvaluationRun",
    "EvaluationMetric",
    "AlertRule",
    "Incident",
    "Alert",
    "IncidentEvent",
    "Notification",
    "NotificationPreference",
    "User",
    "RevokedToken",
    "AuditLog",
    "MonitoringRepository",
    "AsyncMonitoringRepository",
    "ChaosRepository",
    "FeatureRepository",
    "WebsiteNotFoundError",
    "WebsiteAlreadyExistsError",
    "ExperimentNotFoundError",
    "ChaosEventNotFoundError",
    "ChaosStateError",
    "init_db",
    "get_db",
    "save_check_result",
    "get_recent_checks",
    "get_aggregate_stats",
    "create_async_db_engine",
    "get_async_session",
    "validate_connection",
    "init_async_db",
    "close_async_engine",
    "apply_timescaledb_setup",
    "get_hypertable_sql",
    "get_continuous_aggregates_sql",
    "get_retention_and_compression_sql",
    "is_timescaledb_available",
]
