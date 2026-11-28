"""Model Training, Versioning, Artifact Persistence, and Loading (Phase 6)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Any, Sequence
import uuid

import joblib

import config as app_config
from anomaly_detection.anomaly_repository import AnomalyRepository
from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.isolation_forest import IsolationForestDetector
from anomaly_detection.preprocessing import (
    DEFAULT_ISOLATION_FOREST_FEATURES,
    chronological_train_eval_split,
)
from anomaly_detection.utils import ensure_utc, to_feature_dict

logger = logging.getLogger("aiops.anomaly_detection.model_manager")


class InsufficientTrainingDataError(ValueError):
    """Raised when too few Phase 5 feature windows exist to train a model."""


class ModelManager:
    """Manages IF training, chronological splitting, joblib persistence, and loading."""

    def __init__(
        self,
        repository: AnomalyRepository | None = None,
        model_dir: Path | str | None = None,
        config: AnomalyDetectionConfig | None = None,
    ) -> None:
        self.repository = repository or AnomalyRepository()
        self.model_dir = Path(model_dir) if model_dir else app_config.ANOMALY_MODEL_DIR
        self.config = config or AnomalyDetectionConfig()
        self.model_dir.mkdir(parents=True, exist_ok=True)

    def _next_model_version(self, existing_count: int) -> str:
        ts_part = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        return f"if-v{existing_count + 1}.{ts_part}"

    def save_detector_artifact(
        self,
        detector: IsolationForestDetector,
        model_id: str,
        metadata: dict[str, Any],
    ) -> Path:
        """Persist trained IsolationForestDetector bundle and JSON metadata via joblib."""
        self.model_dir.mkdir(parents=True, exist_ok=True)
        artifact_path = self.model_dir / f"{model_id}.joblib"
        meta_path = self.model_dir / f"{model_id}.meta.json"

        bundle = {
            "model_id": model_id,
            "model_version": detector.model_version,
            "feature_version": detector.feature_version,
            "detector": detector,
        }
        joblib.dump(bundle, artifact_path)
        meta_path.write_text(
            json.dumps(metadata, indent=2, default=str),
            encoding="utf-8",
        )
        return artifact_path

    def load_detector_artifact(
        self, artifact_path: Path | str
    ) -> IsolationForestDetector:
        """Load a previously saved IsolationForestDetector bundle from disk."""
        path = Path(artifact_path)
        if not path.exists():
            raise FileNotFoundError(f"Model artifact not found at: {path}")
        bundle = joblib.load(path)
        detector = bundle.get("detector") if isinstance(bundle, dict) else bundle
        if not isinstance(detector, IsolationForestDetector) or not detector.is_fitted:
            raise ValueError(f"Invalid or unfitted IsolationForest artifact: {path}")
        return detector

    def train_from_records(
        self,
        feature_records: Sequence[Any],
        website_id: int | None = None,
        contamination: float | None = None,
        random_state: int | None = None,
        feature_columns: Sequence[str] | None = None,
        train_ratio: float = 0.8,
        model_version: str | None = None,
    ) -> tuple[IsolationForestDetector, dict[str, Any]]:
        """Train Isolation Forest on Phase 5 feature records with chronological split.

        Baseline strategy:
        - When `website_id` is provided, requires `>= min_per_website_training_samples`
          unless explicitly trained on pooled data.
        - Splits records chronologically (no random shuffle) into training & holdout
          evaluation sets, fitting ONLY on the earlier training slice.
        - Never uses ground-truth labels (`is_anomalous`, `ground_truth_labels`) as inputs.
        """
        records = [to_feature_dict(r) for r in feature_records]
        min_required = (
            self.config.min_per_website_training_samples
            if website_id is not None
            else self.config.min_training_samples
        )
        if len(records) < min_required:
            raise InsufficientTrainingDataError(
                f"Need at least {min_required} feature windows to train "
                f"(got {len(records)})."
            )

        train_records, eval_records = chronological_train_eval_split(
            records, train_ratio=train_ratio
        )
        if len(train_records) < max(10, self.config.min_training_samples // 2):
            raise InsufficientTrainingDataError(
                f"Training split too small ({len(train_records)} windows)."
            )

        ver = model_version or self._next_model_version(0)
        feat_ver = str(
            train_records[0].get("feature_version") or app_config.FEATURE_VERSION
        )
        cols = list(feature_columns or DEFAULT_ISOLATION_FOREST_FEATURES)

        detector = IsolationForestDetector(
            feature_columns=cols,
            contamination=contamination,
            random_state=random_state,
            model_version=ver,
            feature_version=feat_ver,
            config=self.config,
        )
        detector.fit(train_records)

        # Evaluate holdout slice unsupervised statistics (never used in fit)
        eval_anomaly_count = 0
        if eval_records:
            eval_results = detector.predict_batch(eval_records)
            eval_anomaly_count = sum(1 for r in eval_results if r.is_anomaly)

        site_tag = website_id if website_id is not None else "pooled"
        model_id = f"if_{site_tag}_{uuid.uuid4().hex[:10]}"
        train_start = ensure_utc(train_records[0]["window_start"])
        train_end = ensure_utc(train_records[-1]["window_end"])
        trained_at = detector.trained_at or datetime.now(timezone.utc)

        metadata: dict[str, Any] = {
            "model_id": model_id,
            "model_type": "isolation_forest",
            "model_version": ver,
            "website_id": website_id,
            "feature_version": feat_ver,
            "feature_columns": list(detector.preprocessor.feature_columns),
            "preprocessing_config": detector.preprocessor.to_config_dict(),
            "hyperparameters": {
                "contamination": detector.contamination,
                "n_estimators": detector.n_estimators,
                "random_state": detector.random_state,
                "train_ratio": train_ratio,
                "holdout_eval_count": len(eval_records),
                "holdout_flagged_count": eval_anomaly_count,
            },
            "training_sample_count": len(train_records),
            "training_start_time": train_start,
            "training_end_time": train_end,
            "status": "READY",
            "is_active": True,
            "trained_at": trained_at,
        }
        artifact_path = self.save_detector_artifact(detector, model_id, metadata)
        metadata["artifact_path"] = str(artifact_path)
        return detector, metadata

    async def train_and_register(
        self,
        website_id: int | None = None,
        window_duration: int = 60,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        contamination: float | None = None,
        random_state: int | None = None,
        feature_columns: Sequence[str] | None = None,
        train_ratio: float = 0.8,
    ) -> dict[str, Any]:
        """Load Phase 5 features from DB, train Isolation Forest, and persist metadata."""
        if website_id is not None:
            await self.repository.get_website_or_raise(website_id)

        features = await self.repository.fetch_features_for_detection(
            website_id=website_id,
            window_duration=window_duration,
            start_time=start_time,
            end_time=end_time,
            limit=20000,
        )
        existing_models = await self.repository.list_models(website_id=website_id)
        ver = self._next_model_version(len(existing_models))

        _, metadata = self.train_from_records(
            feature_records=features,
            website_id=website_id,
            contamination=contamination,
            random_state=random_state,
            feature_columns=feature_columns,
            train_ratio=train_ratio,
            model_version=ver,
        )
        saved_row = await self.repository.save_model_metadata(
            metadata, deactivate_previous=True
        )
        logger.info(
            "Trained and registered Isolation Forest model %s (samples=%d, site=%s)",
            saved_row.model_id,
            saved_row.training_sample_count,
            website_id,
        )
        return saved_row.to_dict()

    async def load_active_detector(
        self, website_id: int | None = None
    ) -> IsolationForestDetector | None:
        """Load active Isolation Forest detector for website (or pooled fallback)."""
        meta = await self.repository.get_active_model_for_website(website_id=website_id)
        if meta is None:
            return None
        try:
            return self.load_detector_artifact(meta.artifact_path)
        except Exception as exc:
            logger.warning(
                "Could not load model artifact %s (%s): %s",
                meta.model_id,
                meta.artifact_path,
                exc,
            )
            return None
