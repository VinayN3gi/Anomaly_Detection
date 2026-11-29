"""AIOps Smart Alerting & Incident Management Package (Phase 8)."""

from alerting.alert_repository import (
    AlertNotFoundError,
    AlertRepository,
    AlertRuleNotFoundError,
    IncidentNotFoundError,
    NotificationNotFoundError,
)
from alerting.alert_service import AlertProcessingPipeline
from alerting.config import (
    AlertingConfig,
    SEVERITY_RANK,
    VALID_CONFIRMATION_MODES,
    VALID_INCIDENT_STATUSES,
    VALID_NOTIFICATION_CHANNELS,
    VALID_RULE_TYPES,
    VALID_SEVERITIES,
)
from alerting.confirmation import ConfirmationEngine, ConfirmationResult
from alerting.deduplication import DeduplicationManager, SuppressionDecision
from alerting.incident_service import IncidentService
from alerting.recovery import RecoveryCheckResult, RecoveryDetector
from alerting.rule_engine import (
    AlertRuleEngine,
    DEFAULT_ALERT_RULES,
    RuleEvaluationMatch,
    validate_rule_config,
)
from alerting.severity import classify_alert_severity, severity_meets_minimum

__all__ = [
    "AlertingConfig",
    "SEVERITY_RANK",
    "VALID_CONFIRMATION_MODES",
    "VALID_INCIDENT_STATUSES",
    "VALID_NOTIFICATION_CHANNELS",
    "VALID_RULE_TYPES",
    "VALID_SEVERITIES",
    "AlertRepository",
    "AlertRuleNotFoundError",
    "AlertNotFoundError",
    "IncidentNotFoundError",
    "NotificationNotFoundError",
    "AlertProcessingPipeline",
    "ConfirmationEngine",
    "ConfirmationResult",
    "DeduplicationManager",
    "SuppressionDecision",
    "IncidentService",
    "RecoveryDetector",
    "RecoveryCheckResult",
    "AlertRuleEngine",
    "DEFAULT_ALERT_RULES",
    "RuleEvaluationMatch",
    "validate_rule_config",
    "classify_alert_severity",
    "severity_meets_minimum",
]
