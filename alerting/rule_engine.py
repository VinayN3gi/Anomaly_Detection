"""Configurable Alert Rule Engine for Phase 8."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from alerting.config import VALID_RULE_TYPES, VALID_SEVERITIES


@dataclass
class RuleEvaluationMatch:
    """Represents a matched alert rule for a website/detection context."""

    rule_id: int | None
    rule_name: str
    rule_type: str
    severity: str
    title: str
    description: str
    metric_details: dict[str, Any]
    confirmation_override: dict[str, Any]


DEFAULT_ALERT_RULES: list[dict[str, Any]] = [
    {
        "name": "availability_website_unavailable",
        "description": "Triggers when probe failure rate or consecutive failures indicate outage.",
        "rule_type": "availability",
        "condition_config": {
            "metric": "failure_rate",
            "operator": ">=",
            "threshold": 0.8,
            "alt_metric": "consecutive_failed_probes",
            "alt_threshold": 3,
        },
        "severity": "CRITICAL",
        "enabled": True,
        "website_id": None,
    },
    {
        "name": "availability_http_5xx_burst",
        "description": "Triggers on elevated HTTP 5xx server error bursts.",
        "rule_type": "availability",
        "condition_config": {
            "metric": "http_5xx_count",
            "operator": ">=",
            "threshold": 3,
        },
        "severity": "HIGH",
        "enabled": True,
        "website_id": None,
    },
    {
        "name": "availability_dns_or_connection_failure",
        "description": "Triggers on DNS resolution or TCP connection failures.",
        "rule_type": "availability",
        "condition_config": {
            "metric": "dns_failure_count",
            "operator": ">=",
            "threshold": 1,
            "alt_metric": "connection_failure_count",
            "alt_threshold": 2,
        },
        "severity": "HIGH",
        "enabled": True,
        "website_id": None,
    },
    {
        "name": "performance_high_latency_or_ttfb",
        "description": "Triggers on high total response latency or TTFB degradation.",
        "rule_type": "performance",
        "condition_config": {
            "metric": "mean_total_time_ms",
            "operator": ">",
            "threshold": 1500.0,
            "alt_metric": "mean_ttfb_ms",
            "alt_threshold": 1000.0,
        },
        "severity": "MEDIUM",
        "enabled": True,
        "website_id": None,
    },
    {
        "name": "performance_gradual_degradation",
        "description": "Triggers on sustained consecutive latency increases.",
        "rule_type": "performance",
        "condition_config": {
            "metric": "consecutive_latency_increases",
            "operator": ">=",
            "threshold": 4,
        },
        "severity": "MEDIUM",
        "enabled": True,
        "website_id": None,
    },
    {
        "name": "ssl_certificate_expiry_or_invalid",
        "description": "Triggers when SSL certificate is expired, invalid, or expiring soon.",
        "rule_type": "ssl",
        "condition_config": {
            "metric": "min_ssl_expiry_days",
            "operator": "<",
            "threshold": 14,
            "alt_metric": "ssl_anomaly_count",
            "alt_threshold": 1,
        },
        "severity": "HIGH",
        "enabled": True,
        "website_id": None,
    },
    {
        "name": "ml_anomaly_detected",
        "description": "Triggers on Phase 6 ML/statistical anomaly detections.",
        "rule_type": "ml_anomaly",
        "condition_config": {
            "methods": [
                "isolation_forest",
                "rolling_zscore",
                "ewma",
                "stl_seasonal",
                "changepoint",
                "ensemble_n_of_m",
                "ensemble_any",
                "combined_individual",
                "static_threshold",
            ]
        },
        "severity": "MEDIUM",
        "enabled": True,
        "website_id": None,
    },
]


def validate_rule_config(
    rule_type: str,
    severity: str,
    condition_config: dict[str, Any],
) -> None:
    """Validate alert rule type, severity, and condition configuration."""
    if rule_type not in VALID_RULE_TYPES:
        raise ValueError(f"rule_type must be one of {VALID_RULE_TYPES}.")
    if severity.upper() not in VALID_SEVERITIES:
        raise ValueError(f"severity must be one of {VALID_SEVERITIES}.")
    if not isinstance(condition_config, dict):
        raise ValueError("condition_config must be a dictionary.")
    op = condition_config.get("operator")
    if op is not None and op not in (">", ">=", "<", "<=", "=="):
        raise ValueError(f"Unsupported operator '{op}' in condition_config.")


def _compare(val: float, operator: str, threshold: float) -> bool:
    if operator == ">":
        return val > threshold
    if operator == ">=":
        return val >= threshold
    if operator == "<":
        return val < threshold
    if operator == "<=":
        return val <= threshold
    if operator == "==":
        return val == threshold
    return False


class AlertRuleEngine:
    """Evaluates configurable DB/default alert rules against detections and features."""

    def __init__(self, rules: Sequence[dict[str, Any]] | None = None) -> None:
        self.rules = list(rules) if rules is not None else list(DEFAULT_ALERT_RULES)

    def evaluate(
        self,
        detection: dict[str, Any],
        feature_context: dict[str, Any] | None = None,
        rules: Sequence[dict[str, Any]] | None = None,
    ) -> list[RuleEvaluationMatch]:
        """Evaluate all applicable enabled rules for a website detection."""
        active_rules = rules if rules is not None else self.rules
        ctx = dict(feature_context or {})
        site_id = int(detection["website_id"])
        det_method = str(detection.get("detection_method") or "")
        is_anom = bool(detection.get("is_anomaly"))
        det_metrics = set(detection.get("detected_metrics") or [])

        matches: list[RuleEvaluationMatch] = []
        for rule in active_rules:
            if not rule.get("enabled", True):
                continue
            rule_site = rule.get("website_id")
            if rule_site is not None and int(rule_site) != site_id:
                continue

            r_type = str(rule["rule_type"])
            cond = dict(rule.get("condition_config") or {})
            matched = False
            details: dict[str, Any] = {}

            if r_type == "ml_anomaly":
                allowed_methods = cond.get("methods")
                method_ok = allowed_methods is None or det_method in set(
                    allowed_methods
                )
                if is_anom and method_ok:
                    matched = True
                    details = {
                        "detection_method": det_method,
                        "anomaly_score": detection.get("anomaly_score"),
                        "detected_metrics": list(det_metrics),
                    }
            else:
                metric = cond.get("metric")
                op = cond.get("operator", ">=")
                thresh = cond.get("threshold")
                if metric and thresh is not None and ctx.get(metric) is not None:
                    val = float(ctx[metric])
                    if _compare(val, op, float(thresh)):
                        matched = True
                        details[metric] = val
                        details["threshold"] = float(thresh)

                alt_metric = cond.get("alt_metric")
                alt_thresh = cond.get("alt_threshold")
                if (
                    not matched
                    and alt_metric
                    and alt_thresh is not None
                    and ctx.get(alt_metric) is not None
                ):
                    alt_val = float(ctx[alt_metric])
                    alt_op = cond.get("alt_operator", op)
                    if _compare(alt_val, alt_op, float(alt_thresh)):
                        matched = True
                        details[alt_metric] = alt_val
                        details["threshold"] = float(alt_thresh)

                # Fallback: if feature context wasn't supplied, match via anomaly's detected_metrics
                if not matched and not ctx and is_anom:
                    if metric and metric in det_metrics:
                        matched = True
                        details["detected_via"] = det_method
                    elif alt_metric and alt_metric in det_metrics:
                        matched = True
                        details["detected_via"] = det_method

            if matched:
                matches.append(
                    RuleEvaluationMatch(
                        rule_id=rule.get("id"),
                        rule_name=str(rule["name"]),
                        rule_type=r_type,
                        severity=str(rule.get("severity") or "MEDIUM").upper(),
                        title=f"[{r_type.upper()}] {rule['name']} on website {site_id}",
                        description=str(
                            rule.get("description")
                            or detection.get("explanation")
                            or "Alert rule triggered."
                        ),
                        metric_details=details,
                        confirmation_override={
                            k: cond[k]
                            for k in (
                                "confirmation_mode",
                                "confirmation_n",
                                "confirmation_m",
                            )
                            if k in cond
                        },
                    )
                )

        return matches
