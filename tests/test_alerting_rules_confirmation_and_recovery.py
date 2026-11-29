"""Unit tests for Phase 8 AlertRuleEngine, Confirmation, Severity, Dedup & Recovery."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from alerting.config import AlertingConfig
from alerting.confirmation import ConfirmationEngine
from alerting.deduplication import DeduplicationManager
from alerting.recovery import RecoveryDetector
from alerting.rule_engine import AlertRuleEngine, DEFAULT_ALERT_RULES
from alerting.severity import classify_alert_severity


def _ts(minute: int) -> datetime:
    return datetime(2026, 4, 1, 0, 0, 0, tzinfo=timezone.utc) + timedelta(
        minutes=minute
    )


def _det(
    minute: int,
    is_anomaly: bool = True,
    method: str = "isolation_forest",
    severity: str = "HIGH",
    score: float = -0.25,
    metrics: list[str] | None = None,
    det_id: int | None = None,
) -> dict:
    return {
        "id": det_id if det_id is not None else minute + 1,
        "website_id": 1,
        "window_start": _ts(minute),
        "window_end": _ts(minute + 1),
        "window_duration": 60,
        "is_anomaly": is_anomaly,
        "severity": severity if is_anomaly else "NONE",
        "detection_method": method,
        "anomaly_score": score,
        "detected_metrics": metrics or ["mean_total_time_ms"],
        "explanation": "Synthetic anomaly",
    }


def test_rule_engine_evaluates_static_availability_ssl_and_ml_rules():
    engine = AlertRuleEngine(DEFAULT_ALERT_RULES)

    # 1. Website outage + HTTP 5xx + SSL expiry + ML anomaly
    det = _det(10, is_anomaly=True, method="isolation_forest")
    feat = {
        "failure_rate": 0.9,
        "consecutive_failed_probes": 4,
        "http_5xx_count": 5,
        "mean_total_time_ms": 2200.0,
        "min_ssl_expiry_days": 5,
    }
    matches = engine.evaluate(det, feature_context=feat)
    matched_names = {m.rule_name for m in matches}
    assert "availability_website_unavailable" in matched_names
    assert "availability_http_5xx_burst" in matched_names
    assert "performance_high_latency_or_ttfb" in matched_names
    assert "ssl_certificate_expiry_or_invalid" in matched_names
    assert "ml_anomaly_detected" in matched_names

    # Disabled rule is skipped
    disabled_rules = [dict(r, enabled=False) for r in DEFAULT_ALERT_RULES]
    assert engine.evaluate(det, feature_context=feat, rules=disabled_rules) == []


def test_confirmation_modes_single_nofm_consecutive_and_agreement():
    cfg = AlertingConfig(confirmation_n=3, confirmation_m=5, detector_agreement_min=2)
    ce = ConfirmationEngine(cfg)
    now = _ts(20)

    # History: windows 0, 2, 4 anomalous; 1, 3 normal -> 3 of last 5!
    history = [
        _det(0, True),
        _det(1, False),
        _det(2, True),
        _det(3, False),
        _det(4, True),
    ]
    res_nofm = ce.evaluate(
        history[-1], history, severity="MEDIUM", mode_override="n_of_m", now_utc=now
    )
    assert res_nofm.confirmed is True
    assert res_nofm.positive_count == 3
    assert len(res_nofm.contributing_observations) == 3

    # Consecutive mode fails on [True, False, True]
    res_cons_fail = ce.evaluate(
        history[-1], history, mode_override="consecutive", n_override=3, now_utc=now
    )
    assert res_cons_fail.confirmed is False

    # Consecutive mode passes on 3 trailing anomalies
    cons_hist = [_det(0, True), _det(1, True), _det(2, True)]
    res_cons_ok = ce.evaluate(
        cons_hist[-1], cons_hist, mode_override="consecutive", n_override=3, now_utc=now
    )
    assert res_cons_ok.confirmed is True

    # Detector agreement mode
    same_win = [
        _det(5, True, method="isolation_forest"),
        _det(5, True, method="rolling_zscore"),
    ]
    res_agree = ce.evaluate(
        same_win[0],
        same_win,
        same_window_detections=same_win,
        mode_override="detector_agreement",
        now_utc=now,
    )
    assert res_agree.confirmed is True
    assert res_agree.agreeing_detectors == 2

    # Single mode confirms immediately
    res_single = ce.evaluate(_det(6, True), [], mode_override="single", now_utc=now)
    assert res_single.confirmed is True


def test_confirmation_handles_incomplete_and_insufficient_windows_safely():
    ce = ConfirmationEngine(AlertingConfig(confirmation_n=3, confirmation_m=5))
    # Window ends in the future -> incomplete -> never confirmed
    future_det = _det(50, True)
    res_incomplete = ce.evaluate(future_det, [], now_utc=_ts(10))
    assert res_incomplete.confirmed is False

    # Only 2 completed windows when 3 required -> insufficient -> not confirmed
    res_insuff = ce.evaluate(
        _det(1, True), [_det(0, True)], severity="MEDIUM", now_utc=_ts(10)
    )
    assert res_insuff.confirmed is False


def test_severity_classification_and_duplicate_suppression_with_escalation():
    assert (
        classify_alert_severity(base_severity="MEDIUM", failure_rate=0.9) == "CRITICAL"
    )
    assert classify_alert_severity(base_severity="LOW", ssl_expiry_days=5) == "HIGH"
    assert classify_alert_severity(base_severity="LOW", agreeing_detectors=3) == "HIGH"

    dedup = DeduplicationManager(AlertingConfig(cooldown_seconds=300))
    active_inc = {
        "incident_id": "INC-1-TEST",
        "severity": "MEDIUM",
        "last_notified_at": _ts(10),
    }

    # Same severity within cooldown -> suppressed
    sup_same = dedup.evaluate_suppression(
        active_inc, new_severity="MEDIUM", now_utc=_ts(12)
    )
    assert sup_same.suppress_notification is True
    assert sup_same.severity_escalated is False

    # Severity escalated -> bypasses cooldown
    sup_esc = dedup.evaluate_suppression(
        active_inc, new_severity="CRITICAL", now_utc=_ts(12)
    )
    assert sup_esc.suppress_notification is False
    assert sup_esc.severity_escalated is True


def test_recovery_detector_requires_consecutive_healthy_probes_and_no_missing_resolve():
    rd = RecoveryDetector(AlertingConfig(recovery_consecutive_probes=3))
    inc = {
        "alert_category": "performance",
        "last_detected_at": _ts(5),
    }

    # Missing telemetry -> does NOT resolve
    r_missing = rd.check_recovery(inc, recent_probes=[], now_utc=_ts(10))
    assert r_missing.recovered is False

    # Only 2 healthy probes -> does NOT resolve
    probes_two = [
        {
            "timestamp": _ts(6),
            "is_up": True,
            "http_status_code": 200,
            "response_time_ms": 120.0,
        },
        {
            "timestamp": _ts(7),
            "is_up": True,
            "http_status_code": 200,
            "response_time_ms": 110.0,
        },
    ]
    assert rd.check_recovery(inc, probes_two, now_utc=_ts(10)).recovered is False

    # 3 healthy probes but one has high latency for performance incident -> does NOT resolve
    probes_slow = probes_two + [
        {
            "timestamp": _ts(8),
            "is_up": True,
            "http_status_code": 200,
            "response_time_ms": 3000.0,
        },
    ]
    assert rd.check_recovery(inc, probes_slow, now_utc=_ts(10)).recovered is False

    # 3 consecutive healthy fast probes + no active anomalies -> recovers!
    probes_ok = probes_two + [
        {
            "timestamp": _ts(8),
            "is_up": True,
            "http_status_code": 200,
            "response_time_ms": 100.0,
        },
    ]
    r_ok = rd.check_recovery(inc, probes_ok, now_utc=_ts(10))
    assert r_ok.recovered is True
    assert r_ok.healthy_probe_streak == 3
