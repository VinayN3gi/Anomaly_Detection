"""Chronological Experiment Runner, Validation Tuning & Orchestration (Phase 7)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Any, Iterable, Sequence
import uuid

import numpy as np
from sklearn.metrics import precision_recall_curve, roc_curve

from anomaly_detection.changepoint_detector import ChangePointDetector
from anomaly_detection.config import AnomalyDetectionConfig
from anomaly_detection.detection_engine import AnomalyDetectionEngine
from anomaly_detection.ewma_detector import EWMADetector
from anomaly_detection.isolation_forest import IsolationForestDetector
from anomaly_detection.seasonal_detector import STLSeasonalDetector
from anomaly_detection.threshold_detector import StaticThresholdDetector
from anomaly_detection.utils import ensure_utc, to_feature_dict
from anomaly_detection.zscore_detector import RollingZScoreDetector
from evaluation.config import EvaluationConfig
from evaluation.dataset_builder import (
    EvaluationRow,
    build_evaluation_dataset,
    chronological_train_val_test_split,
)
from evaluation.detector_comparison import (
    compare_detectors,
    compute_selection_objective,
    evaluate_single_detector,
)
from evaluation.evaluation_repository import EvaluationRepository
from evaluation.mlflow_tracker import MLflowTracker, get_git_commit_hash
from evaluation.report_generator import ReportGenerator

logger = logging.getLogger("aiops.evaluation.runner")


def _compute_pr_roc_summary(rows: Sequence[EvaluationRow]) -> dict[str, Any] | None:
    """Compute PR and ROC curve points when continuous anomaly scores exist."""
    scored = [
        r
        for r in rows
        if r.is_labeled
        and r.ground_truth_anomaly is not None
        and r.anomaly_score is not None
    ]
    if len(scored) < 4:
        return None
    y_true = np.asarray([1 if r.ground_truth_anomaly else 0 for r in scored])
    if len(set(y_true.tolist())) < 2:
        return None

    # IsolationForest decision_function is negative=anomaly; invert so higher=more anomalous
    scores = np.asarray(
        [
            (
                -float(r.anomaly_score)
                if r.detection_method == "isolation_forest"
                else float(r.anomaly_score)
            )
            for r in scored
        ],
        dtype=float,
    )
    prec, rec, _ = precision_recall_curve(y_true, scores)
    fpr, tpr, _ = roc_curve(y_true, scores)
    return {
        "precision_recall_curve": {
            "precision": [round(float(x), 4) for x in prec[:50]],
            "recall": [round(float(x), 4) for x in rec[:50]],
        },
        "roc_curve": {
            "fpr": [round(float(x), 4) for x in fpr[:50]],
            "tpr": [round(float(x), 4) for x in tpr[:50]],
        },
    }


def _flatten_metrics_for_db(detail: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten classification, operational, and fault-category metrics for DB storage."""
    rows: list[dict[str, Any]] = []
    cls = detail["classification"]
    op = detail["operational"]

    for key in (
        "tp",
        "tn",
        "fp",
        "fn",
        "precision",
        "recall",
        "f1_score",
        "accuracy",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
        "balanced_accuracy",
        "matthews_corrcoef",
        "evaluated_observations",
    ):
        rows.append(
            {
                "metric_name": key,
                "metric_value": cls.get(key),
                "metric_category": "classification",
                "fault_category": "ALL",
            }
        )

    for key in (
        "event_detection_rate",
        "false_alerts_per_website_week",
        "evaluation_coverage",
        "median_detection_delay_seconds",
        "p95_detection_delay_seconds",
    ):
        rows.append(
            {
                "metric_name": key,
                "metric_value": op.get(key),
                "metric_category": "operational",
                "fault_category": "ALL",
            }
        )

    rows.append(
        {
            "metric_name": "selection_objective",
            "metric_value": detail.get("selection_objective"),
            "metric_category": "selection",
            "fault_category": "ALL",
        }
    )

    for cat, cat_m in detail.get("fault_categories", {}).items():
        for key in (
            "actual_events",
            "detected_events",
            "missed_events",
            "detection_rate",
            "precision",
            "recall",
            "f1_score",
            "median_detection_delay_seconds",
        ):
            rows.append(
                {
                    "metric_name": key,
                    "metric_value": cat_m.get(key),
                    "metric_category": "fault_category",
                    "fault_category": cat,
                }
            )
    return rows


class ExperimentRunner:
    """Orchestrates reproducible Phase 7 evaluation and tuning experiments."""

    def __init__(
        self,
        repository: EvaluationRepository | None = None,
        tracker: MLflowTracker | None = None,
        report_generator: ReportGenerator | None = None,
        config: EvaluationConfig | None = None,
    ) -> None:
        self.config = config or EvaluationConfig()
        self.config.validate()
        self.repository = repository or EvaluationRepository()
        self.tracker = tracker or MLflowTracker(config=self.config)
        self.report_generator = report_generator or ReportGenerator(config=self.config)

    def _generate_causal_predictions(
        self,
        history_prefix: Sequence[dict[str, Any]],
        eval_slice: Sequence[dict[str, Any]],
        anomaly_cfg: AnomalyDetectionConfig,
        iso_detector: IsolationForestDetector | None = None,
        include_retrospective_changepoint: bool = False,
    ) -> list[dict[str, Any]]:
        """Run all Phase 6 detectors causally across `eval_slice`."""
        thresh_det = StaticThresholdDetector(anomaly_cfg)
        zscore_det = RollingZScoreDetector(anomaly_cfg)
        ewma_det = EWMADetector(anomaly_cfg)
        stl_det = STLSeasonalDetector(anomaly_cfg)
        cp_det = ChangePointDetector(anomaly_cfg)
        engine = AnomalyDetectionEngine(config=anomaly_cfg)

        combined_timeline = sorted(
            list(history_prefix) + list(eval_slice),
            key=lambda d: (ensure_utc(d["window_start"]), int(d.get("website_id", 0))),
        )
        prefix_len = len(history_prefix)
        preds: list[dict[str, Any]] = []

        for idx in range(prefix_len, len(combined_timeline)):
            curr = combined_timeline[idx]
            site_id = int(curr["website_id"])
            # Strictly causal prior history for same website only
            prior_site = [
                r for r in combined_timeline[:idx] if int(r["website_id"]) == site_id
            ]
            det_time = ensure_utc(curr["window_end"])

            results = [
                thresh_det.detect(curr),
                zscore_det.detect(curr, prior_site),
                ewma_det.detect(curr, prior_site),
                stl_det.detect(curr, prior_site),
                cp_det.detect(curr, prior_site, mode="online"),
            ]
            if iso_detector is not None and iso_detector.is_fitted:
                results.append(iso_detector.detect(curr))

            combined = engine.combine_detector_results(curr, results, strategy="n_of_m")
            for res in [combined] + [r for r in results if r.status == "OK"]:
                preds.append(
                    res.to_persistence_dict(
                        website_id=site_id,
                        window_start=curr["window_start"],
                        window_end=curr["window_end"],
                        window_duration=int(curr.get("window_duration") or 60),
                        detected_at=det_time,
                    )
                )

            if include_retrospective_changepoint:
                site_all = [
                    r for r in combined_timeline if int(r["website_id"]) == site_id
                ]
                retro = cp_det.detect(curr, site_all, mode="retrospective")
                if retro.status == "OK":
                    rec = retro.to_persistence_dict(
                        website_id=site_id,
                        window_start=curr["window_start"],
                        window_end=curr["window_end"],
                        window_duration=int(curr.get("window_duration") or 60),
                        detected_at=det_time,
                    )
                    rec["detection_method"] = "changepoint_retrospective"
                    rec["is_retrospective"] = True
                    preds.append(rec)

        return preds

    def _tune_on_validation(
        self,
        train_records: list[dict[str, Any]],
        val_records: list[dict[str, Any]],
        chaos_events: list[Any],
        random_state: int,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Tune detector parameters strictly on validation slice (never test set)."""
        cfg = self.config
        tuning_log: list[dict[str, Any]] = []
        best_params: dict[str, Any] = {
            "isolation_contamination": 0.05,
            "zscore_threshold": 3.0,
            "ewma_alpha": 0.3,
        }

        # 1. Tune Isolation Forest contamination (fit ONLY on train, eval ONLY on val)
        best_if_obj = -999.0
        for contam in cfg.isolation_forest_contaminations:
            det = IsolationForestDetector(
                contamination=contam, random_state=random_state
            )
            det.fit(train_records)
            preds = []
            for r in val_records:
                res = det.detect(r)
                preds.append(
                    res.to_persistence_dict(
                        website_id=int(r["website_id"]),
                        window_start=r["window_start"],
                        window_end=r["window_end"],
                        window_duration=int(r.get("window_duration") or 60),
                        detected_at=ensure_utc(r["window_end"]),
                    )
                )
            rows, _ = build_evaluation_dataset(
                preds, chaos_events, config=cfg, now_utc=datetime.now(timezone.utc)
            )
            eval_res = evaluate_single_detector(
                "isolation_forest", rows, chaos_events, config=cfg
            )
            obj = eval_res["selection_objective"]
            tuning_log.append(
                {
                    "detection_method": "isolation_forest",
                    "params": {"contamination": contam, "random_state": random_state},
                    "selection_objective": obj,
                    "f1_score": eval_res["classification"]["f1_score"],
                    "false_alerts_per_week": eval_res["operational"][
                        "false_alerts_per_website_week"
                    ],
                }
            )
            if obj > best_if_obj:
                best_if_obj = obj
                best_params["isolation_contamination"] = contam

        # 2. Tune Rolling Z-Score threshold on validation slice
        best_z_obj = -999.0
        for z_thresh in cfg.zscore_thresholds:
            acfg = AnomalyDetectionConfig(zscore_threshold=z_thresh)
            zdet = RollingZScoreDetector(acfg)
            preds = []
            combined_hist = train_records + val_records
            for i in range(len(train_records), len(combined_hist)):
                curr = combined_hist[i]
                site_id = int(curr["website_id"])
                prior = [
                    x for x in combined_hist[:i] if int(x["website_id"]) == site_id
                ]
                res = zdet.detect(curr, prior)
                if res.status == "OK":
                    preds.append(
                        res.to_persistence_dict(
                            website_id=site_id,
                            window_start=curr["window_start"],
                            window_end=curr["window_end"],
                            window_duration=int(curr.get("window_duration") or 60),
                            detected_at=ensure_utc(curr["window_end"]),
                        )
                    )
            rows, _ = build_evaluation_dataset(
                preds, chaos_events, config=cfg, now_utc=datetime.now(timezone.utc)
            )
            eval_res = evaluate_single_detector(
                "rolling_zscore", rows, chaos_events, config=cfg
            )
            obj = eval_res["selection_objective"]
            tuning_log.append(
                {
                    "detection_method": "rolling_zscore",
                    "params": {"zscore_threshold": z_thresh},
                    "selection_objective": obj,
                    "f1_score": eval_res["classification"]["f1_score"],
                    "false_alerts_per_week": eval_res["operational"][
                        "false_alerts_per_website_week"
                    ],
                }
            )
            if obj > best_z_obj:
                best_z_obj = obj
                best_params["zscore_threshold"] = z_thresh

        return best_params, tuning_log

    async def run_chronological_experiment(
        self,
        feature_records: Iterable[Any],
        chaos_events: Iterable[Any],
        random_state: int = 42,
        tune_on_validation: bool = True,
        persist_to_db: bool = True,
        log_to_mlflow: bool = True,
        export_reports: bool = True,
    ) -> dict[str, Any]:
        """Run full leak-free train/val/test evaluation & track in MLflow + DB."""
        started_at = datetime.now(timezone.utc)
        feat_dicts = [to_feature_dict(f) for f in feature_records]
        events_list = list(chaos_events)

        train_recs, val_recs, test_recs = chronological_train_val_test_split(
            feat_dicts,
            train_ratio=self.config.train_ratio,
            val_ratio=self.config.val_ratio,
        )

        best_params = {
            "isolation_contamination": 0.05,
            "zscore_threshold": 3.0,
            "ewma_alpha": 0.3,
        }
        tuning_log: list[dict[str, Any]] = []
        if tune_on_validation and len(val_recs) >= 3:
            best_params, tuning_log = self._tune_on_validation(
                train_recs, val_recs, events_list, random_state=random_state
            )

        # Fit final Isolation Forest ONLY on train (+ optional val? keep strictly train to avoid val contamination)
        anomaly_cfg = AnomalyDetectionConfig(
            zscore_threshold=best_params["zscore_threshold"],
            ewma_alpha=best_params["ewma_alpha"],
            isolation_contamination=best_params["isolation_contamination"],
            isolation_random_state=random_state,
        )
        iso_detector = IsolationForestDetector(
            contamination=best_params["isolation_contamination"],
            random_state=random_state,
            config=anomaly_cfg,
        )
        iso_detector.fit(train_recs)

        # Evaluate strictly on untouched chronological test slice
        test_preds = self._generate_causal_predictions(
            history_prefix=train_recs + val_recs,
            eval_slice=test_recs,
            anomaly_cfg=anomaly_cfg,
            iso_detector=iso_detector,
        )
        eval_rows, dataset_summary = build_evaluation_dataset(
            test_preds,
            chaos_events=events_list,
            feature_windows=test_recs,
            config=self.config,
            now_utc=datetime.now(timezone.utc),
        )
        comparison = compare_detectors(eval_rows, events_list, config=self.config)

        git_hash = get_git_commit_hash()
        ds_start = ensure_utc(feat_dicts[0]["window_start"]).isoformat()
        ds_end = ensure_utc(feat_dicts[-1]["window_end"]).isoformat()
        train_period = {
            "start": ensure_utc(train_recs[0]["window_start"]).isoformat(),
            "end": ensure_utc(train_recs[-1]["window_end"]).isoformat(),
            "count": len(train_recs),
        }
        eval_period = {
            "start": ensure_utc(test_recs[0]["window_start"]).isoformat(),
            "end": ensure_utc(test_recs[-1]["window_end"]).isoformat(),
            "count": len(test_recs),
        }

        persisted_runs: list[dict[str, Any]] = []
        mlflow_runs: list[dict[str, Any]] = []
        completed_at = datetime.now(timezone.utc)

        for method, detail in comparison["detailed_results"].items():
            run_uuid = f"eval_{method}_{uuid.uuid4().hex[:10]}"
            method_rows = [r for r in eval_rows if r.detection_method == method]
            pr_roc = _compute_pr_roc_summary(method_rows)
            params = {
                "random_state": random_state,
                "train_ratio": self.config.train_ratio,
                "val_ratio": self.config.val_ratio,
                "test_ratio": self.config.test_ratio,
                **best_params,
            }
            if method == "isolation_forest":
                params["n_estimators"] = iso_detector.n_estimators
                params["feature_columns"] = list(
                    iso_detector.preprocessor.feature_columns
                )

            meta = {
                "run_uuid": run_uuid,
                "git_commit_hash": git_hash,
                "evaluation_mode": detail["evaluation_mode"],
                "dataset_start": ds_start,
                "dataset_end": ds_end,
                "training_period": train_period,
                "evaluation_period": eval_period,
                "selection_objective": detail["selection_objective"],
            }

            mlflow_res = {"status": "SKIPPED", "mlflow_run_id": None}
            if log_to_mlflow:
                mlflow_res = self.tracker.log_evaluation_run(
                    run_name=f"{method}_{detail['model_version']}",
                    detection_method=method,
                    model_version=detail["model_version"],
                    feature_version=str(test_recs[0].get("feature_version") or "1.0.0"),
                    parameters=params,
                    classification_metrics=detail["classification"],
                    operational_metrics=detail["operational"],
                    fault_category_report=detail["fault_categories"],
                    metadata=meta,
                    sklearn_model=(
                        iso_detector.model if method == "isolation_forest" else None
                    ),
                    pr_roc_data=pr_roc,
                )
            mlflow_runs.append(
                {"detection_method": method, "run_uuid": run_uuid, **mlflow_res}
            )

            if persist_to_db:
                saved_run = await self.repository.save_evaluation_run(
                    run_data={
                        "run_uuid": run_uuid,
                        "experiment_name": self.config.mlflow_experiment_name,
                        "mlflow_run_id": mlflow_res.get("mlflow_run_id"),
                        "detection_method": method,
                        "model_version": detail["model_version"],
                        "feature_version": str(
                            test_recs[0].get("feature_version") or "1.0.0"
                        ),
                        "dataset_start": ds_start,
                        "dataset_end": ds_end,
                        "training_period": train_period,
                        "evaluation_period": eval_period,
                        "parameters": params,
                        "evaluation_config": {
                            "tolerance_seconds": self.config.event_match_tolerance_seconds,
                            "false_alert_gap_seconds": self.config.false_alert_gap_seconds,
                            "overlap_policy": self.config.overlap_policy,
                        },
                        "git_commit_hash": git_hash,
                        "status": "COMPLETED",
                        "started_at": started_at,
                        "completed_at": completed_at,
                    },
                    metrics=_flatten_metrics_for_db(detail),
                )
                persisted_runs.append(saved_run.to_dict())

        report_bundle = self.report_generator.build_report_bundle(
            comparison_result=comparison,
            tuning_results=tuning_log,
            mlflow_summary=mlflow_runs,
            metadata={
                "dataset_summary": dataset_summary,
                "training_period": train_period,
                "evaluation_period": eval_period,
                "git_commit_hash": git_hash,
            },
        )
        export_paths = (
            self.report_generator.export_reports(report_bundle)
            if export_reports
            else {}
        )

        return {
            "status": "COMPLETED",
            "dataset_summary": dataset_summary,
            "best_online_method": comparison["best_online_method"],
            "best_selection_objective": comparison["best_selection_objective"],
            "comparison_table": comparison["comparison_table"],
            "tuning_results": tuning_log,
            "persisted_runs": persisted_runs,
            "mlflow_runs": mlflow_runs,
            "export_paths": export_paths,
            "report_bundle": report_bundle,
        }

    async def evaluate_from_database(
        self,
        website_id: int | None = None,
        window_duration: int = 60,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        log_to_mlflow: bool = True,
        export_reports: bool = True,
    ) -> dict[str, Any]:
        """Evaluate persisted Phase 6 predictions in DB against Phase 4 ChaosEvents."""
        started_at = datetime.now(timezone.utc)
        inputs = await self.repository.load_evaluation_inputs(
            website_id=website_id,
            window_duration=window_duration,
            start_time=start_time,
            end_time=end_time,
        )
        preds = inputs["predictions"]
        events = inputs["events"]
        features = inputs["features"]

        eval_rows, ds_summary = build_evaluation_dataset(
            predictions=preds,
            chaos_events=events,
            feature_windows=features,
            start_time=start_time,
            end_time=end_time,
            config=self.config,
        )
        if not eval_rows:
            return {
                "status": "NO_DATA",
                "dataset_summary": ds_summary,
                "best_online_method": None,
                "comparison_table": [],
                "persisted_runs": [],
                "mlflow_runs": [],
                "export_paths": {},
            }

        comparison = compare_detectors(eval_rows, events, config=self.config)
        git_hash = get_git_commit_hash()
        persisted_runs: list[dict[str, Any]] = []
        mlflow_runs: list[dict[str, Any]] = []
        completed_at = datetime.now(timezone.utc)

        for method, detail in comparison["detailed_results"].items():
            run_uuid = f"eval_db_{method}_{uuid.uuid4().hex[:10]}"
            meta = {
                "run_uuid": run_uuid,
                "git_commit_hash": git_hash,
                "evaluation_mode": detail["evaluation_mode"],
                "website_id": website_id,
                "window_duration": window_duration,
                "selection_objective": detail["selection_objective"],
            }
            ml_res = {"status": "SKIPPED", "mlflow_run_id": None}
            if log_to_mlflow:
                ml_res = self.tracker.log_evaluation_run(
                    run_name=f"db_{method}_{detail['model_version']}",
                    detection_method=method,
                    model_version=detail["model_version"],
                    feature_version="1.0.0",
                    parameters={
                        "website_id": website_id,
                        "window_duration": window_duration,
                    },
                    classification_metrics=detail["classification"],
                    operational_metrics=detail["operational"],
                    fault_category_report=detail["fault_categories"],
                    metadata=meta,
                )
            mlflow_runs.append({"detection_method": method, **ml_res})

            saved_run = await self.repository.save_evaluation_run(
                run_data={
                    "run_uuid": run_uuid,
                    "experiment_name": self.config.mlflow_experiment_name,
                    "mlflow_run_id": ml_res.get("mlflow_run_id"),
                    "detection_method": method,
                    "model_version": detail["model_version"],
                    "feature_version": "1.0.0",
                    "dataset_start": eval_rows[0].window_start,
                    "dataset_end": eval_rows[-1].window_end,
                    "training_period": {},
                    "evaluation_period": {
                        "start": eval_rows[0].window_start.isoformat(),
                        "end": eval_rows[-1].window_end.isoformat(),
                        "count": len(eval_rows),
                    },
                    "parameters": {
                        "website_id": website_id,
                        "window_duration": window_duration,
                    },
                    "evaluation_config": {
                        "tolerance_seconds": self.config.event_match_tolerance_seconds,
                        "false_alert_gap_seconds": self.config.false_alert_gap_seconds,
                    },
                    "git_commit_hash": git_hash,
                    "status": "COMPLETED",
                    "started_at": started_at,
                    "completed_at": completed_at,
                },
                metrics=_flatten_metrics_for_db(detail),
            )
            persisted_runs.append(saved_run.to_dict())

        report_bundle = self.report_generator.build_report_bundle(
            comparison_result=comparison,
            mlflow_summary=mlflow_runs,
            metadata={"dataset_summary": ds_summary, "git_commit_hash": git_hash},
        )
        export_paths = (
            self.report_generator.export_reports(report_bundle)
            if export_reports
            else {}
        )
        return {
            "status": "COMPLETED",
            "dataset_summary": ds_summary,
            "best_online_method": comparison["best_online_method"],
            "best_selection_objective": comparison["best_selection_objective"],
            "comparison_table": comparison["comparison_table"],
            "persisted_runs": persisted_runs,
            "mlflow_runs": mlflow_runs,
            "export_paths": export_paths,
            "report_bundle": report_bundle,
        }
