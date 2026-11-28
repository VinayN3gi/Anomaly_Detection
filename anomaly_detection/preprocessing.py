"""ML Feature Preprocessing, Leakage Guards, and Chronological Splitting (Phase 6)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler

from anomaly_detection.utils import ensure_utc, safe_float, to_feature_dict
from feature_engineering.feature_validation import (
    FORBIDDEN_ML_COLUMNS,
    ML_INPUT_FEATURE_COLUMNS,
)

# Default curated subset of Phase 5 numerical features used by Isolation Forest.
# Excludes IDs, timestamps, and all ground-truth labels.
DEFAULT_ISOLATION_FOREST_FEATURES: tuple[str, ...] = (
    "mean_dns_lookup_ms",
    "mean_tcp_connect_ms",
    "mean_tls_handshake_ms",
    "mean_ttfb_ms",
    "mean_total_time_ms",
    "p95_total_time_ms",
    "std_total_time_ms",
    "failure_rate",
    "http_error_rate",
    "http_5xx_count",
    "http_4xx_count",
    "timeout_count",
    "connection_failure_count",
    "min_ssl_expiry_days",
    "ssl_anomaly_count",
    "dns_failure_count",
    "latency_rolling_zscore",
    "ewma_ttfb_ms",
    "ewma_total_time_ms",
    "ewma_failure_rate",
    "log_mean_ttfb_ms",
    "log_mean_total_time_ms",
    "log_p95_total_time_ms",
    "consecutive_latency_increases",
    "consecutive_failed_probes",
    "failure_rate_trend",
)


def validate_ml_feature_columns(feature_columns: Sequence[str]) -> list[str]:
    """Ensure requested ML columns are strictly numeric and contain no forbidden labels/IDs."""
    validated: list[str] = []
    allowed = set(ML_INPUT_FEATURE_COLUMNS)
    for col in feature_columns:
        if col in FORBIDDEN_ML_COLUMNS:
            raise ValueError(
                f"Forbidden column '{col}' cannot be used as an ML input feature."
            )
        if col not in allowed:
            raise ValueError(
                f"Unknown or non-ML feature column '{col}' not in Phase 5 ML whitelist."
            )
        if col not in validated:
            validated.append(col)
    if not validated:
        raise ValueError("At least one valid ML feature column is required.")
    return validated


def chronological_train_eval_split(
    records: Sequence[Any],
    train_ratio: float = 0.8,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split feature records chronologically (past -> train, future -> eval).

    Never randomly shuffles time-series records to prevent future-data leakage.
    """
    if not (0.1 <= train_ratio <= 0.95):
        raise ValueError("train_ratio must be in [0.1, 0.95].")

    sorted_dicts = sorted(
        (to_feature_dict(r) for r in records),
        key=lambda d: (ensure_utc(d["window_start"]), d.get("website_id", 0)),
    )
    if len(sorted_dicts) < 2:
        return sorted_dicts, []

    split_idx = max(1, min(len(sorted_dicts) - 1, int(len(sorted_dicts) * train_ratio)))
    return sorted_dicts[:split_idx], sorted_dicts[split_idx:]


@dataclass
class MLFeaturePreprocessor:
    """Missing-value imputer + StandardScaler fitted strictly on training data."""

    feature_columns: list[str]
    imputation_strategy: str = "median"
    scale_features: bool = True

    def __post_init__(self) -> None:
        self.feature_columns = validate_ml_feature_columns(self.feature_columns)
        self.imputer = SimpleImputer(strategy=self.imputation_strategy)
        self.scaler = StandardScaler() if self.scale_features else None
        self.fallback_medians: list[float] = [0.0] * len(self.feature_columns)
        self.is_fitted: bool = False

    def extract_matrix(self, records: Sequence[Any]) -> np.ndarray:
        """Build float64 matrix (N x D) extracting ONLY validated ML columns."""
        rows: list[list[float]] = []
        for rec in records:
            d = to_feature_dict(rec)
            row_vals: list[float] = []
            for col in self.feature_columns:
                val = safe_float(d.get(col))
                row_vals.append(np.nan if val is None else val)
            rows.append(row_vals)
        if not rows:
            return np.empty((0, len(self.feature_columns)), dtype=np.float64)
        return np.asarray(rows, dtype=np.float64)

    def fit_transform(self, records: Sequence[Any]) -> np.ndarray:
        """Fit imputer and scaler on training records and return transformed matrix."""
        mat = self.extract_matrix(records)
        if mat.shape[0] == 0:
            raise ValueError("Cannot fit MLFeaturePreprocessor on empty dataset.")

        # Guard all-NaN columns before sklearn SimpleImputer warns/drops
        for j in range(mat.shape[1]):
            col_vals = mat[:, j]
            if np.all(np.isnan(col_vals)):
                mat[:, j] = 0.0
                self.fallback_medians[j] = 0.0
            else:
                self.fallback_medians[j] = float(np.nanmedian(col_vals))

        imputed = self.imputer.fit_transform(mat)
        if self.scaler is not None:
            transformed = self.scaler.fit_transform(imputed)
        else:
            transformed = imputed
        self.is_fitted = True
        return transformed

    def transform(self, records: Sequence[Any]) -> np.ndarray:
        """Transform evaluation or inference records using fitted training statistics."""
        if not self.is_fitted:
            raise RuntimeError(
                "MLFeaturePreprocessor must be fitted before transform()."
            )
        mat = self.extract_matrix(records)
        if mat.shape[0] == 0:
            return mat
        imputed = self.imputer.transform(mat)
        # Ensure any remaining NaN from all-NaN training col falls back safely
        if np.isnan(imputed).any():
            for j in range(imputed.shape[1]):
                mask = np.isnan(imputed[:, j])
                if mask.any():
                    imputed[mask, j] = self.fallback_medians[j]
        if self.scaler is not None:
            return self.scaler.transform(imputed)
        return imputed

    def to_config_dict(self) -> dict[str, Any]:
        """Serialize preprocessing configuration for model metadata persistence."""
        return {
            "feature_columns": list(self.feature_columns),
            "imputation_strategy": self.imputation_strategy,
            "scale_features": self.scale_features,
            "fallback_medians": list(self.fallback_medians),
        }
