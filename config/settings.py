"""Centralized Settings Module for Website Monitoring & Anomaly Detection.

Uses pathlib for cross-platform path handling, resolving all paths relative
to the project root directory. Supports environment-based overrides via .env.
"""

from __future__ import annotations

import os
from pathlib import Path
import secrets

from sqlalchemy.engine import make_url

# Project metadata
PROJECT_NAME: str = "AIOps - Website Monitoring & Anomaly Detection Platform"
PROJECT_VERSION: str = "1.0.0"
PROJECT_DESCRIPTION: str = (
    "Production-grade universal website monitoring and anomaly detection platform "
    "with real-time HTTP/DNS/SSL probes, background scheduling, structured telemetry, "
    "and time-series anomaly detection."
)
APP_ENV: str = os.getenv("APP_ENV", "development").strip().lower()

# Project root directory resolved relative to this file
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent

# Core project directories
DATA_DIR: Path = PROJECT_ROOT / "data"
RAW_DATA_DIR: Path = DATA_DIR / "raw"
PROCESSED_DATA_DIR: Path = DATA_DIR / "processed"
NOTEBOOKS_DIR: Path = PROJECT_ROOT / "notebooks"
LOGS_DIR: Path = PROJECT_ROOT / "logs"
MODELS_DIR: Path = PROJECT_ROOT / "models"
TESTS_DIR: Path = PROJECT_ROOT / "tests"

# Platform modular architecture directories
CONFIG_DIR: Path = PROJECT_ROOT / "config"
MONITORING_DIR: Path = PROJECT_ROOT / "monitoring"
SERVICES_DIR: Path = PROJECT_ROOT / "services"
DATABASE_DIR: Path = PROJECT_ROOT / "database"
SCHEDULER_DIR: Path = PROJECT_ROOT / "scheduler"
API_DIR: Path = PROJECT_ROOT / "api"
ANOMALY_DETECTION_DIR: Path = PROJECT_ROOT / "anomaly_detection"
ALERTING_DIR: Path = PROJECT_ROOT / "alerting"
FEATURE_ENGINEERING_DIR: Path = PROJECT_ROOT / "feature_engineering"
EVALUATION_DIR: Path = PROJECT_ROOT / "evaluation"

# Database path (SQLite default, PostgreSQL/TimescaleDB supported)
DEFAULT_DB_PATH: Path = DATA_DIR / "monitoring.db"
DB_PATH: Path = Path(os.getenv("DATABASE_PATH", str(DEFAULT_DB_PATH)))
DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{DB_PATH}")

# PostgreSQL / TimescaleDB specific connection details
POSTGRES_USER: str = os.getenv("POSTGRES_USER", "aiops_user")
POSTGRES_PASSWORD: str = os.getenv("POSTGRES_PASSWORD", "aiops_password")
POSTGRES_DB: str = os.getenv("POSTGRES_DB", "aiops_monitoring")
POSTGRES_HOST: str = os.getenv("POSTGRES_HOST", "localhost")
POSTGRES_PORT: int = int(os.getenv("POSTGRES_PORT", "5432"))

# Database connection pooling parameters
DB_POOL_SIZE: int = int(os.getenv("DB_POOL_SIZE", "10"))
DB_MAX_OVERFLOW: int = int(os.getenv("DB_MAX_OVERFLOW", "20"))
DB_POOL_TIMEOUT: float = float(os.getenv("DB_POOL_TIMEOUT", "30.0"))
DB_POOL_RECYCLE: int = int(os.getenv("DB_POOL_RECYCLE", "3600"))

# TimescaleDB retention and compression policies
TIMESCALE_COMPRESSION_AGE: str = os.getenv("TIMESCALE_COMPRESSION_AGE", "7 days")
TIMESCALE_RETENTION_AGE: str = os.getenv("TIMESCALE_RETENTION_AGE", "30 days")


def get_async_database_url(sync_url: str | None = None) -> str:
    """Derive asynchronous database URL compatible with asyncpg / aiosqlite.

    Args:
        sync_url: Optional synchronous connection string (defaults to DATABASE_URL).

    Returns:
        Asynchronous driver connection string.
    """
    url = sync_url or os.getenv("ASYNC_DATABASE_URL") or DATABASE_URL
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+asyncpg://", 1)
    elif url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+asyncpg://", 1)
    elif url.startswith("sqlite:///"):
        return url.replace("sqlite:///", "sqlite+aiosqlite:///", 1)
    return url


ASYNC_DATABASE_URL: str = get_async_database_url()

# Monitoring engine defaults
DEFAULT_CHECK_INTERVAL: int = int(os.getenv("DEFAULT_CHECK_INTERVAL", "60"))
REQUEST_TIMEOUT: float = float(os.getenv("REQUEST_TIMEOUT", "10.0"))
CONNECT_TIMEOUT: float = float(os.getenv("CONNECT_TIMEOUT", "5.0"))
MAX_REDIRECTS: int = int(os.getenv("MAX_REDIRECTS", "5"))
USER_AGENT: str = "AIOps-Website-Monitor/1.0 (+https://aiops-monitor.local)"

# Network and SSRF security restrictions
ALLOWED_SCHEMES: tuple[str, ...] = ("http", "https")
ALLOWED_PORTS: tuple[int, ...] = (80, 443, 8080, 8443)

# Chaos Engineering & Controlled Fault Injection Settings (Phase 4)
CHAOS_ENABLED: bool = os.getenv("CHAOS_ENABLED", "true").lower() in ("1", "true", "yes")
CHAOS_API_TOKEN: str = os.getenv("CHAOS_API_TOKEN", "aiops-chaos-dev-token")
CHAOS_TARGET_HTTP_URL: str = os.getenv(
    "CHAOS_TARGET_HTTP_URL", "http://chaos-target:8080"
)
CHAOS_TARGET_HTTPS_URL: str = os.getenv(
    "CHAOS_TARGET_HTTPS_URL", "https://chaos-target:8443"
)
CHAOS_TARGET_CONTROL_URL: str = os.getenv(
    "CHAOS_TARGET_CONTROL_URL", "http://chaos-target:8081"
)
CHAOS_ALLOWED_HOSTS: tuple[str, ...] = tuple(
    h.strip().lower()
    for h in os.getenv(
        "CHAOS_ALLOWED_HOSTS", "chaos-target,chaos-target-proxy,toxiproxy"
    ).split(",")
    if h.strip()
)
CHAOS_TLS_DIR: Path = Path(os.getenv("CHAOS_TLS_DIR", str(DATA_DIR / "chaos_certs")))
TOXIPROXY_API_URL: str = os.getenv("TOXIPROXY_API_URL", "http://toxiproxy:8474")
TOXIPROXY_ENABLED: bool = os.getenv("TOXIPROXY_ENABLED", "false").lower() in (
    "1",
    "true",
    "yes",
)

# Feature Engineering & Metrics Processing Settings (Phase 5)
FEATURE_VERSION: str = os.getenv("FEATURE_VERSION", "1.0.0")
FEATURE_WINDOWS: tuple[int, ...] = tuple(
    int(w.strip())
    for w in os.getenv("FEATURE_WINDOWS", "60,300,900").split(",")
    if w.strip()
)
FEATURE_ROLLING_HORIZONS: tuple[int, ...] = tuple(
    int(h.strip())
    for h in os.getenv("FEATURE_ROLLING_HORIZONS", "300,900,3600").split(",")
    if h.strip()
)
FEATURE_PRIMARY_ROLLING_HORIZON: int = int(
    os.getenv("FEATURE_PRIMARY_ROLLING_HORIZON", "900")
)
FEATURE_EWMA_ALPHA: float = float(os.getenv("FEATURE_EWMA_ALPHA", "0.3"))
FEATURE_MAX_PLAUSIBLE_LATENCY_MS: float = float(
    os.getenv("FEATURE_MAX_PLAUSIBLE_LATENCY_MS", "300000.0")
)
FEATURE_SCHEDULER_ENABLED: bool = os.getenv(
    "FEATURE_SCHEDULER_ENABLED", "false"
).lower() in ("1", "true", "yes")
FEATURE_PROCESSING_INTERVAL: int = int(os.getenv("FEATURE_PROCESSING_INTERVAL", "60"))

# Machine Learning & Anomaly Detection Settings (Phase 6)
ANOMALY_MODEL_DIR: Path = Path(
    os.getenv("ANOMALY_MODEL_DIR", str(MODELS_DIR / "artifacts"))
)
ANOMALY_DETECTION_SCHEDULER_ENABLED: bool = os.getenv(
    "ANOMALY_DETECTION_SCHEDULER_ENABLED", "false"
).lower() in ("1", "true", "yes")
ANOMALY_DETECTION_INTERVAL: int = int(os.getenv("ANOMALY_DETECTION_INTERVAL", "60"))
ANOMALY_ZSCORE_THRESHOLD: float = float(os.getenv("ANOMALY_ZSCORE_THRESHOLD", "3.0"))
ANOMALY_EWMA_LATENCY_RATIO_THRESHOLD: float = float(
    os.getenv("ANOMALY_EWMA_LATENCY_RATIO_THRESHOLD", "1.75")
)
ANOMALY_EWMA_FAILURE_DELTA_THRESHOLD: float = float(
    os.getenv("ANOMALY_EWMA_FAILURE_DELTA_THRESHOLD", "0.15")
)
ANOMALY_ISOLATION_CONTAMINATION: float = float(
    os.getenv("ANOMALY_ISOLATION_CONTAMINATION", "0.05")
)
ANOMALY_ISOLATION_RANDOM_STATE: int = int(
    os.getenv("ANOMALY_ISOLATION_RANDOM_STATE", "42")
)
ANOMALY_COMBINATION_STRATEGY: str = os.getenv("ANOMALY_COMBINATION_STRATEGY", "n_of_m")
ANOMALY_CONFIRMATION_MIN_DETECTORS: int = int(
    os.getenv("ANOMALY_CONFIRMATION_MIN_DETECTORS", "2")
)

# Phase 7: Model Evaluation, Experiment Tracking & MLflow Integration
EVALUATION_REPORTS_DIR: Path = Path(
    os.getenv("EVALUATION_REPORTS_DIR", str(DATA_DIR / "evaluation_reports"))
)
MLFLOW_TRACKING_URI: str = os.getenv(
    "MLFLOW_TRACKING_URI",
    f"sqlite:///{(DATA_DIR / 'mlflow.db').as_posix()}",
)
MLFLOW_EXPERIMENT_NAME: str = os.getenv(
    "MLFLOW_EXPERIMENT_NAME", "website-anomaly-detection"
)
EVALUATION_EVENT_MATCH_TOLERANCE_SECONDS: int = int(
    os.getenv("EVALUATION_EVENT_MATCH_TOLERANCE_SECONDS", "120")
)
EVALUATION_FALSE_ALERT_GAP_SECONDS: int = int(
    os.getenv("EVALUATION_FALSE_ALERT_GAP_SECONDS", "300")
)
EVALUATION_TRAIN_RATIO: float = float(os.getenv("EVALUATION_TRAIN_RATIO", "0.6"))
EVALUATION_VAL_RATIO: float = float(os.getenv("EVALUATION_VAL_RATIO", "0.2"))

# Phase 8: Smart Alerting, Incident Management & Notifications
NOTIFICATIONS_DIR: Path = PROJECT_ROOT / "notifications"
ALERTING_SCHEDULER_ENABLED: bool = (
    os.getenv("ALERTING_SCHEDULER_ENABLED", "false").lower() == "true"
)
ALERTING_INTERVAL: int = int(os.getenv("ALERTING_INTERVAL", "60"))
ALERT_CONFIRMATION_MODE: str = os.getenv("ALERT_CONFIRMATION_MODE", "n_of_m")
ALERT_CONFIRMATION_N: int = int(os.getenv("ALERT_CONFIRMATION_N", "3"))
ALERT_CONFIRMATION_M: int = int(os.getenv("ALERT_CONFIRMATION_M", "5"))
ALERT_DETECTOR_AGREEMENT_MIN: int = int(os.getenv("ALERT_DETECTOR_AGREEMENT_MIN", "2"))
ALERT_COOLDOWN_SECONDS: int = int(os.getenv("ALERT_COOLDOWN_SECONDS", "300"))
INCIDENT_GROUPING_WINDOW_SECONDS: int = int(
    os.getenv("INCIDENT_GROUPING_WINDOW_SECONDS", "1800")
)
INCIDENT_RECOVERY_CONSECUTIVE_PROBES: int = int(
    os.getenv("INCIDENT_RECOVERY_CONSECUTIVE_PROBES", "3")
)
INCIDENT_REOPEN_WINDOW_SECONDS: int = int(
    os.getenv("INCIDENT_REOPEN_WINDOW_SECONDS", "900")
)

NOTIFICATIONS_IN_APP_ENABLED: bool = (
    os.getenv("NOTIFICATIONS_IN_APP_ENABLED", "true").lower() == "true"
)
NOTIFICATIONS_EMAIL_ENABLED: bool = (
    os.getenv("NOTIFICATIONS_EMAIL_ENABLED", "false").lower() == "true"
)
SMTP_HOST: str = os.getenv("SMTP_HOST", "")
SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
SMTP_SENDER: str = os.getenv("SMTP_SENDER", "aiops-alerts@example.com")
SMTP_USE_TLS: bool = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
ALERT_EMAIL_RECIPIENTS: list[str] = [
    r.strip() for r in os.getenv("ALERT_EMAIL_RECIPIENTS", "").split(",") if r.strip()
]

NOTIFICATIONS_SLACK_ENABLED: bool = (
    os.getenv("NOTIFICATIONS_SLACK_ENABLED", "false").lower() == "true"
)
SLACK_WEBHOOK_URL: str = os.getenv("SLACK_WEBHOOK_URL", "")
NOTIFICATION_MAX_RETRIES: int = int(os.getenv("NOTIFICATION_MAX_RETRIES", "3"))
NOTIFICATION_RATE_LIMIT_PER_MIN: int = int(
    os.getenv("NOTIFICATION_RATE_LIMIT_PER_MIN", "20")
)

# Phase 9: API Hardening, JWT Authentication, RBAC & Rate Limiting
AUTH_REQUIRED: bool = os.getenv("AUTH_REQUIRED", "false").lower() == "true"
JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY") or secrets.token_urlsafe(32)
_JWT_SECRET_KEY_WAS_SET = bool(os.getenv("JWT_SECRET_KEY"))
JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(
    os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "30")
)
JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = int(
    os.getenv("JWT_REFRESH_TOKEN_EXPIRE_DAYS", "7")
)
CORS_ALLOWED_ORIGINS: list[str] = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://127.0.0.1:8000",
    ).split(",")
    if origin.strip()
]
MAX_REQUEST_BODY_BYTES: int = int(os.getenv("MAX_REQUEST_BODY_BYTES", "1048576"))
RATE_LIMIT_ENABLED: bool = os.getenv("RATE_LIMIT_ENABLED", "true").lower() == "true"
RATE_LIMIT_LOGIN_PER_MIN: int = int(os.getenv("RATE_LIMIT_LOGIN_PER_MIN", "10"))
RATE_LIMIT_REGISTER_PER_MIN: int = int(os.getenv("RATE_LIMIT_REGISTER_PER_MIN", "5"))
RATE_LIMIT_WRITE_PER_MIN: int = int(os.getenv("RATE_LIMIT_WRITE_PER_MIN", "30"))
RATE_LIMIT_READ_PER_MIN: int = int(os.getenv("RATE_LIMIT_READ_PER_MIN", "120"))
RATE_LIMIT_HEAVY_PER_MIN: int = int(os.getenv("RATE_LIMIT_HEAVY_PER_MIN", "10"))
SCHEDULER_ENABLED: bool = os.getenv("SCHEDULER_ENABLED", "true").lower() == "true"


def validate_runtime_configuration() -> None:
    """Reject weak or incomplete credentials when running in production mode."""
    if APP_ENV not in {"production", "prod"}:
        return

    errors: list[str] = []
    if not AUTH_REQUIRED:
        errors.append("AUTH_REQUIRED")
    if (
        not _JWT_SECRET_KEY_WAS_SET
        or len(JWT_SECRET_KEY) < 32
        or "change-me" in JWT_SECRET_KEY.lower()
        or "replace" in JWT_SECRET_KEY.lower()
    ):
        errors.append("JWT_SECRET_KEY")

    try:
        database_url = make_url(DATABASE_URL)
    except Exception:
        database_url = None
    if (
        database_url is None
        or database_url.get_backend_name() != "postgresql"
        or not database_url.password
        or len(database_url.password) < 24
        or "change-me" in database_url.password.lower()
        or "replace" in database_url.password.lower()
    ):
        errors.append("POSTGRES_PASSWORD")

    if CHAOS_ENABLED and (
        len(CHAOS_API_TOKEN) < 32
        or "change-me" in CHAOS_API_TOKEN.lower()
        or "replace" in CHAOS_API_TOKEN.lower()
    ):
        errors.append("CHAOS_API_TOKEN")

    if errors:
        raise RuntimeError(
            "Invalid production configuration. Set secure values for: "
            + ", ".join(sorted(set(errors)))
        )


# API Server defaults
API_HOST: str = os.getenv("API_HOST", "127.0.0.1")
API_PORT: int = int(os.getenv("API_PORT", "8000"))

# Logging defaults
LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
LOG_FORMAT: str = os.getenv("LOG_FORMAT", "console")

# Essential project directories for validation and setup
PROJECT_DIRECTORIES: tuple[Path, ...] = (
    DATA_DIR,
    RAW_DATA_DIR,
    PROCESSED_DATA_DIR,
    NOTEBOOKS_DIR,
    LOGS_DIR,
    MODELS_DIR,
    TESTS_DIR,
    CONFIG_DIR,
    MONITORING_DIR,
    SERVICES_DIR,
    DATABASE_DIR,
    SCHEDULER_DIR,
    API_DIR,
    ANOMALY_DETECTION_DIR,
    ALERTING_DIR,
    FEATURE_ENGINEERING_DIR,
    ANOMALY_MODEL_DIR,
    EVALUATION_REPORTS_DIR,
)


def ensure_directories_exist() -> None:
    """Create essential project directories if they do not exist."""
    for directory in PROJECT_DIRECTORIES:
        directory.mkdir(parents=True, exist_ok=True)
