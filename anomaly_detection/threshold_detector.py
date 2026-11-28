"""Static Threshold Baseline Anomaly Detector (Phase 6)."""

from __future__ import annotations

from typing import Any

from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.utils import (
    DetectorResult,
    classify_severity,
    safe_float,
    to_feature_dict,
)


class StaticThresholdDetector:
    """Configurable rule-based baseline detector for website telemetry features."""

    METHOD_NAME = "static_threshold"
    MODEL_VERSION = "rule-v1"

    def __init__(self, config: AnomalyDetectionConfig | None = None) -> None:
        self.config = config or AnomalyDetectionConfig()

    def detect(self, feature_record: Any) -> DetectorResult:
        """Evaluate static threshold rules against a single Phase 5 feature window."""
        rec = to_feature_dict(feature_record)
        cfg = self.config

        breaches: list[dict[str, Any]] = []
        detected_metrics: list[str] = []
        notes: list[str] = []
        max_ratio = 0.0

        def _check_upper(
            metric: str,
            threshold: float,
            message: str,
        ) -> None:
            nonlocal max_ratio
            val = safe_float(rec.get(metric))
            if val is not None and val > threshold:
                ratio = val / max(threshold, 1e-6)
                max_ratio = max(max_ratio, ratio)
                detected_metrics.append(metric)
                breaches.append(
                    {"metric": metric, "value": val, "threshold": threshold}
                )
                notes.append(message.format(val=val, threshold=threshold))

        _check_upper(
            "mean_total_time_ms",
            cfg.max_total_time_ms,
            "Total response latency ({val:.1f} ms) exceeded static threshold ({threshold:.1f} ms).",
        )
        _check_upper(
            "p95_total_time_ms",
            cfg.max_p95_total_time_ms,
            "P95 response latency ({val:.1f} ms) exceeded static threshold ({threshold:.1f} ms).",
        )
        _check_upper(
            "mean_ttfb_ms",
            cfg.max_ttfb_ms,
            "TTFB ({val:.1f} ms) exceeded static threshold ({threshold:.1f} ms).",
        )
        _check_upper(
            "mean_dns_lookup_ms",
            cfg.max_dns_lookup_ms,
            "DNS lookup latency ({val:.1f} ms) exceeded static threshold ({threshold:.1f} ms).",
        )
        _check_upper(
            "mean_tcp_connect_ms",
            cfg.max_tcp_connect_ms,
            "TCP connection latency ({val:.1f} ms) exceeded static threshold ({threshold:.1f} ms).",
        )
        _check_upper(
            "mean_tls_handshake_ms",
            cfg.max_tls_handshake_ms,
            "TLS handshake latency ({val:.1f} ms) exceeded static threshold ({threshold:.1f} ms).",
        )
        _check_upper(
            "http_error_rate",
            cfg.max_http_error_rate,
            "HTTP error rate ({val:.2%}) exceeded static threshold ({threshold:.2%}).",
        )
        _check_upper(
            "failure_rate",
            cfg.max_failure_rate,
            "Probe failure rate ({val:.2%}) exceeded static threshold ({threshold:.2%}).",
        )

        # HTTP 5xx burst check even when total probe count is small
        http_5xx = int(rec.get("http_5xx_count") or 0)
        probe_count = int(rec.get("probe_count") or 0)
        http_5xx_rate = (http_5xx / probe_count) if probe_count > 0 else 0.0
        if http_5xx > 0 and http_5xx_rate > cfg.max_http_error_rate:
            if "http_5xx_count" not in detected_metrics:
                detected_metrics.append("http_5xx_count")
            breaches.append(
                {
                    "metric": "http_5xx_count",
                    "value": http_5xx,
                    "rate": round(http_5xx_rate, 4),
                    "threshold_rate": cfg.max_http_error_rate,
                }
            )
            notes.append(
                f"HTTP 5xx server error burst detected ({http_5xx}/{probe_count} probes)."
            )

        # DNS resolution failure count
        dns_failures = int(rec.get("dns_failure_count") or 0)
        if dns_failures >= cfg.max_dns_failure_count:
            detected_metrics.append("dns_failure_count")
            breaches.append(
                {
                    "metric": "dns_failure_count",
                    "value": dns_failures,
                    "threshold": cfg.max_dns_failure_count,
                }
            )
            notes.append(f"DNS resolution failures detected ({dns_failures} failures).")

        # SSL certificate expiration or explicit SSL anomaly
        ssl_days = rec.get("min_ssl_expiry_days")
        ssl_anom = int(rec.get("ssl_anomaly_count") or 0)
        if ssl_days is not None and int(ssl_days) < cfg.min_ssl_expiry_days:
            detected_metrics.append("min_ssl_expiry_days")
            breaches.append(
                {
                    "metric": "min_ssl_expiry_days",
                    "value": int(ssl_days),
                    "threshold": cfg.min_ssl_expiry_days,
                }
            )
            notes.append(
                f"SSL certificate is approaching expiration ({int(ssl_days)} days remaining)."
            )
        if ssl_anom > 0:
            detected_metrics.append("ssl_anomaly_count")
            breaches.append({"metric": "ssl_anomaly_count", "value": ssl_anom})
            notes.append(f"SSL certificate anomaly detected ({ssl_anom} probes).")

        is_anomaly = len(breaches) > 0
        severity = classify_severity(
            is_anomaly=is_anomaly,
            magnitude=max_ratio * 2.0 if is_anomaly else 0.0,
            failure_rate=safe_float(rec.get("failure_rate")),
            http_error_rate=safe_float(rec.get("http_error_rate")),
            ssl_expiry_days=int(ssl_days) if ssl_days is not None else None,
            dns_failure_count=dns_failures,
        )
        explanation = (
            " ".join(notes)
            if is_anomaly
            else "All metrics are within configured static thresholds."
        )

        return DetectorResult(
            detection_method=self.METHOD_NAME,
            is_anomaly=is_anomaly,
            severity=severity,
            anomaly_score=round(max_ratio, 4) if is_anomaly else 0.0,
            detected_metrics=detected_metrics,
            explanation=explanation,
            model_version=self.MODEL_VERSION,
            status="OK",
            detector_metadata={
                "rule_breaches": breaches,
                "breach_count": len(breaches),
            },
        )
