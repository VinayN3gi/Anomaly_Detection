"""Isolation Forest Unsupervised ML Anomaly Detector (Phase 6)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Sequence

import numpy as np
from sklearn.ensemble import IsolationForest

from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.preprocessing import (
    DEFAULT_ISOLATION_FOREST_FEATURES,
    MLFeaturePreprocessor,
)
from anomaly_detection.utils import (
    DetectorResult,
    build_ground_explanation,
    classify_severity,
    safe_float,
    to_feature_dict,
)


class IsolationForestDetector:
    """Primary unsupervised ML anomaly detector using scikit-learn IsolationForest.

    Prediction semantics:
    - `-1` = Anomaly
    - `1`  = Normal

    Score semantics:
    - `decision_function(X)` returns signed anomaly scores where negative values
      indicate anomalous samples and positive values indicate normal samples.
    - This score is NOT a calibrated probability.
    """

    METHOD_NAME = "isolation_forest"

    def __init__(
        self,
        feature_columns: Sequence[str] | None = None,
        contamination: float | None = None,
        n_estimators: int | None = None,
        random_state: int | None = None,
        model_version: str = "if-v1.0.0",
        feature_version: str = "1.0.0",
        config: AnomalyDetectionConfig | None = None,
    ) -> None:
        cfg = config or AnomalyDetectionConfig()
        cols = list(feature_columns or DEFAULT_ISOLATION_FOREST_FEATURES)
        self.preprocessor = MLFeaturePreprocessor(feature_columns=cols)
        self.contamination = (
            contamination
            if contamination is not None
            else cfg.isolation_contamination
        )
        self.n_estimators = (
            n_estimators if n_estimators is not None else cfg.isolation_n_estimators
        )
        self.random_state = (
            random_state if random_state is not None else cfg.isolation_random_state
        )
        self.model_version = model_version
        self.feature_version = feature_version
        self.trained_at: datetime | None = None
        self.training_sample_count: int = 0
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=1,
        )
        self.is_fitted: bool = False

    def fit(self, training_records: Sequence[Any]) -> "IsolationForestDetector":
        """Fit preprocessing pipeline and IsolationForest on unlabeled/historical features."""
        X_train = self.preprocessor.fit_transform(training_records)
        self.model.fit(X_train)
        self.is_fitted = True
        self.trained_at = datetime.now(timezone.utc)
        self.training_sample_count = int(X_train.shape[0])
        return self

    def predict_batch(self, records: Sequence[Any]) -> list[DetectorResult]:
        """Predict anomalies (-1=Anomaly, 1=Normal) and decision scores for records."""
        if not self.is_fitted:
            raise RuntimeError("IsolationForestDetector is not fitted.")
        if not records:
            return []

        X = self.preprocessor.transform(records)
        raw_preds = self.model.predict(X)  # -1 = anomaly, 1 = normal
        decision_scores = self.model.decision_function(X)

        results: list[DetectorResult] = []
        for rec, pred, score in zip(records, raw_preds, decision_scores):
            d = to_feature_dict(rec)
            is_anom = int(pred) == -1
            score_f = round(float(score), 6)

            # Identify top shifted standardized features to ground explanation
            idx = len(results)
            z_row = X[idx]
            ranked = sorted(
                zip(self.preprocessor.feature_columns, z_row),
                key=lambda item: abs(float(item[1])),
                reverse=True,
            )
            top_metrics = [
                col for col, z_val in ranked[:4] if abs(float(z_val)) >= 1.5
            ]
            if is_anom and not top_metrics:
                top_metrics = [col for col, _ in ranked[:2]]

            # Magnitude proxy for severity (higher when decision_function is more negative)
            magnitude = max(1.5, abs(score_f) * 15.0) if is_anom else 0.0
            severity = classify_severity(
                is_anomaly=is_anom,
                magnitude=magnitude,
                failure_rate=safe_float(d.get("failure_rate")),
                http_error_rate=safe_float(d.get("http_error_rate")),
                ssl_expiry_days=(
                    int(d["min_ssl_expiry_days"])
                    if d.get("min_ssl_expiry_days") is not None
                    else None
                ),
                dns_failure_count=int(d.get("dns_failure_count") or 0),
            )
            explanation = build_ground_explanation(
                detected_metrics=top_metrics,
                is_anomaly=is_anom,
                source_kind="ml",
            )
            results.append(
                DetectorResult(
                    detection_method=self.METHOD_NAME,
                    is_anomaly=is_anom,
                    severity=severity,
                    anomaly_score=score_f,
                    detected_metrics=top_metrics if is_anom else [],
                    explanation=explanation,
                    model_version=self.model_version,
                    status="OK",
                    detector_metadata={
                        "raw_prediction": int(pred),  # -1 = Anomaly, 1 = Normal
                        "score_type": "sklearn_decision_function",
                        "score_interpretation": (
                            "Signed Isolation Forest decision_function score "
                            "(negative = anomaly, positive = normal; NOT a probability)."
                        ),
                        "feature_version": self.feature_version,
                        "feature_count": len(self.preprocessor.feature_columns),
                    },
                )
            )
        return results

    def detect(self, feature_record: Any) -> DetectorResult:
        """Run Isolation Forest inference on a single Phase 5 feature window."""
        return self.predict_batch([feature_record])[0]
