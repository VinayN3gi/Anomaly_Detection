"""MLflow Experiment Tracking Integration for Anomaly Detection (Phase 7)."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

import mlflow
from mlflow.tracking import MlflowClient

from evaluation.config import EvaluationConfig

logger = logging.getLogger("aiops.evaluation.mlflow")

# Suppress MLflow agent hint log noise during automated runs
os.environ.setdefault("MLFLOW_DISABLE_AGENT_HINT", "1")


def get_git_commit_hash() -> str | None:
    """Return current HEAD git commit hash if available."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
        )
        return out.strip() or None
    except Exception:
        return None


def _sanitize_param_value(val: Any) -> str:
    """Convert parameter values into safe MLflow param strings (max 500 chars)."""
    if isinstance(val, (list, tuple, dict)):
        raw = json.dumps(val, default=str)
    else:
        raw = str(val)
    return raw[:500]


class MLflowTracker:
    """Graceful wrapper around MLflow for logging params, metrics, and artifacts."""

    def __init__(
        self,
        tracking_uri: str | None = None,
        experiment_name: str | None = None,
        config: EvaluationConfig | None = None,
    ) -> None:
        cfg = config or EvaluationConfig()
        self.tracking_uri = tracking_uri or cfg.mlflow_tracking_uri
        self.experiment_name = experiment_name or cfg.mlflow_experiment_name

    def _ensure_experiment(self) -> tuple[MlflowClient, str]:
        mlflow.set_tracking_uri(self.tracking_uri)
        client = MlflowClient(tracking_uri=self.tracking_uri)
        exp = client.get_experiment_by_name(self.experiment_name)
        if exp is None:
            exp_id = client.create_experiment(self.experiment_name)
        else:
            exp_id = exp.experiment_id
        return client, exp_id

    def log_evaluation_run(
        self,
        run_name: str,
        detection_method: str,
        model_version: str,
        feature_version: str,
        parameters: dict[str, Any],
        classification_metrics: dict[str, Any],
        operational_metrics: dict[str, Any],
        fault_category_report: dict[str, Any],
        metadata: dict[str, Any],
        sklearn_model: Any | None = None,
        pr_roc_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Log a complete evaluation run to MLflow, failing gracefully if unavailable."""
        try:
            _, exp_id = self._ensure_experiment()
            with mlflow.start_run(experiment_id=exp_id, run_name=run_name) as run:
                run_id = run.info.run_id

                # Tags for reproducibility & filtering (never log secrets/credentials)
                mlflow.set_tags(
                    {
                        "detection_method": detection_method,
                        "model_version": model_version,
                        "feature_version": feature_version,
                        "git_commit": metadata.get("git_commit_hash") or "unknown",
                        "evaluation_mode": metadata.get(
                            "evaluation_mode", "causal_online"
                        ),
                    }
                )

                # Parameters
                safe_params: dict[str, str] = {
                    "detection_method": detection_method,
                    "model_version": model_version,
                    "feature_version": feature_version,
                }
                for k, v in parameters.items():
                    if any(
                        secret in k.lower()
                        for secret in ("token", "password", "secret", "key")
                    ):
                        continue
                    safe_params[k] = _sanitize_param_value(v)
                mlflow.log_params(safe_params)

                # Core scalar metrics
                scalar_metrics: dict[str, float] = {}
                for key in (
                    "precision",
                    "recall",
                    "f1_score",
                    "accuracy",
                    "specificity",
                    "false_positive_rate",
                    "false_negative_rate",
                    "balanced_accuracy",
                    "matthews_corrcoef",
                    "tp",
                    "tn",
                    "fp",
                    "fn",
                    "evaluated_observations",
                ):
                    if classification_metrics.get(key) is not None:
                        scalar_metrics[key] = float(classification_metrics[key])

                for key in (
                    "event_detection_rate",
                    "false_alerts_per_website_week",
                    "evaluation_coverage",
                    "median_detection_delay_seconds",
                    "p95_detection_delay_seconds",
                ):
                    if operational_metrics.get(key) is not None:
                        scalar_metrics[key] = float(operational_metrics[key])

                if metadata.get("selection_objective") is not None:
                    scalar_metrics["selection_objective"] = float(
                        metadata["selection_objective"]
                    )
                mlflow.log_metrics(scalar_metrics)

                # Structured JSON artifacts
                with tempfile.TemporaryDirectory() as tmpdir:
                    tmp = Path(tmpdir)
                    cm = {
                        "tp": classification_metrics.get("tp", 0),
                        "tn": classification_metrics.get("tn", 0),
                        "fp": classification_metrics.get("fp", 0),
                        "fn": classification_metrics.get("fn", 0),
                    }
                    (tmp / "confusion_matrix.json").write_text(
                        json.dumps(cm, indent=2), encoding="utf-8"
                    )
                    (tmp / "classification_report.json").write_text(
                        json.dumps(classification_metrics, indent=2, default=str),
                        encoding="utf-8",
                    )
                    (tmp / "evaluation_summary.json").write_text(
                        json.dumps(
                            {
                                "classification": classification_metrics,
                                "operational": operational_metrics,
                                "metadata": metadata,
                            },
                            indent=2,
                            default=str,
                        ),
                        encoding="utf-8",
                    )
                    (tmp / "per_fault_category_report.json").write_text(
                        json.dumps(fault_category_report, indent=2, default=str),
                        encoding="utf-8",
                    )
                    (tmp / "experiment_metadata.json").write_text(
                        json.dumps(metadata, indent=2, default=str),
                        encoding="utf-8",
                    )
                    (tmp / "feature_config.json").write_text(
                        json.dumps(
                            {"feature_columns": parameters.get("feature_columns", [])},
                            indent=2,
                            default=str,
                        ),
                        encoding="utf-8",
                    )
                    if pr_roc_data:
                        (tmp / "pr_roc_curves.json").write_text(
                            json.dumps(pr_roc_data, indent=2, default=str),
                            encoding="utf-8",
                        )
                    mlflow.log_artifacts(str(tmp), artifact_path="evaluation")

                # Log IsolationForest sklearn model if provided
                if sklearn_model is not None:
                    try:
                        mlflow.sklearn.log_model(
                            sk_model=sklearn_model,
                            name="isolation_forest_model",
                            skops_trusted_types=["sklearn.tree._tree.Tree"],
                        )
                    except TypeError:
                        mlflow.sklearn.log_model(
                            sk_model=sklearn_model,
                            artifact_path="isolation_forest_model",
                        )

            return {"status": "LOGGED", "mlflow_run_id": run_id, "error": None}
        except Exception as exc:
            logger.warning("MLflow logging failed gracefully: %s", exc)
            return {
                "status": "MLFLOW_UNAVAILABLE",
                "mlflow_run_id": None,
                "error": str(exc),
            }

    def list_experiments(self) -> dict[str, Any]:
        """List MLflow experiments gracefully."""
        try:
            mlflow.set_tracking_uri(self.tracking_uri)
            client = MlflowClient(tracking_uri=self.tracking_uri)
            exps = client.search_experiments()
            return {
                "available": True,
                "tracking_uri": self.tracking_uri,
                "experiments": [
                    {
                        "experiment_id": e.experiment_id,
                        "name": e.name,
                        "lifecycle_stage": e.lifecycle_stage,
                        "artifact_location": e.artifact_location,
                    }
                    for e in exps
                ],
                "error": None,
            }
        except Exception as exc:
            logger.warning("Failed to list MLflow experiments: %s", exc)
            return {
                "available": False,
                "tracking_uri": self.tracking_uri,
                "experiments": [],
                "error": str(exc),
            }

    def get_run(self, mlflow_run_id: str) -> dict[str, Any]:
        """Retrieve a specific MLflow run safely."""
        try:
            mlflow.set_tracking_uri(self.tracking_uri)
            client = MlflowClient(tracking_uri=self.tracking_uri)
            run = client.get_run(mlflow_run_id)
            return {
                "available": True,
                "run_id": run.info.run_id,
                "experiment_id": run.info.experiment_id,
                "run_name": run.info.run_name,
                "status": run.info.status,
                "start_time": run.info.start_time,
                "end_time": run.info.end_time,
                "params": dict(run.data.params),
                "metrics": dict(run.data.metrics),
                "tags": {
                    k: v
                    for k, v in run.data.tags.items()
                    if not k.startswith("mlflow.")
                },
                "error": None,
            }
        except Exception as exc:
            logger.warning("Failed to fetch MLflow run %s: %s", mlflow_run_id, exc)
            return {
                "available": False,
                "run_id": mlflow_run_id,
                "error": str(exc),
            }
