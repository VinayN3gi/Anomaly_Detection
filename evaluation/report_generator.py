"""Structured Evaluation Report Generator (JSON & CSV via Pandas)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from evaluation.config import EvaluationConfig


class ReportGenerator:
    """Generates and exports Phase 7 evaluation reports in JSON and CSV formats."""

    def __init__(
        self,
        reports_dir: Path | str | None = None,
        config: EvaluationConfig | None = None,
    ) -> None:
        cfg = config or EvaluationConfig()
        self.reports_dir = Path(reports_dir) if reports_dir else cfg.reports_dir
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def build_report_bundle(
        self,
        comparison_result: dict[str, Any],
        tuning_results: list[dict[str, Any]] | None = None,
        mlflow_summary: list[dict[str, Any]] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Assemble complete structured evaluation report dictionary."""
        detailed = comparison_result.get("detailed_results", {})

        confusion_matrices = {
            method: {
                "tp": res["classification"]["tp"],
                "tn": res["classification"]["tn"],
                "fp": res["classification"]["fp"],
                "fn": res["classification"]["fn"],
                "evaluated_observations": res["classification"][
                    "evaluated_observations"
                ],
            }
            for method, res in detailed.items()
        }

        fault_category_report: list[dict[str, Any]] = []
        detection_delay_report: list[dict[str, Any]] = []
        false_alert_report: list[dict[str, Any]] = []

        for method, res in detailed.items():
            op = res["operational"]
            delay = op["detection_delay"]
            fa = op["false_alerts"]
            detection_delay_report.append(
                {
                    "detection_method": method,
                    "total_events": delay["total_events"],
                    "detected_events": delay["detected_events"],
                    "missed_events": delay["missed_events"],
                    "event_detection_rate": delay["event_detection_rate"],
                    "mean_delay_seconds": delay["mean_seconds"],
                    "median_delay_seconds": delay["median_seconds"],
                    "p95_delay_seconds": delay["p95_seconds"],
                    "max_delay_seconds": delay["max_seconds"],
                }
            )
            false_alert_report.append(
                {
                    "detection_method": method,
                    **fa,
                }
            )
            for cat, cat_metrics in res.get("fault_categories", {}).items():
                fault_category_report.append(
                    {"detection_method": method, **cat_metrics}
                )

        return {
            "metadata": metadata or {},
            "overall_comparison": comparison_result.get("comparison_table", []),
            "best_online_method": comparison_result.get("best_online_method"),
            "best_selection_objective": comparison_result.get(
                "best_selection_objective"
            ),
            "confusion_matrices": confusion_matrices,
            "fault_category_report": fault_category_report,
            "detection_delay_report": detection_delay_report,
            "false_alert_report": false_alert_report,
            "tuning_results": tuning_results or [],
            "mlflow_experiment_summary": mlflow_summary or [],
        }

    def export_reports(
        self,
        report_bundle: dict[str, Any],
        prefix: str = "evaluation_report",
    ) -> dict[str, str]:
        """Write JSON bundle and Pandas CSV reports to `self.reports_dir`."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        paths: dict[str, str] = {}

        json_path = self.reports_dir / f"{prefix}.json"
        json_path.write_text(
            json.dumps(report_bundle, indent=2, default=str),
            encoding="utf-8",
        )
        paths["json"] = str(json_path)

        comp_df = pd.DataFrame(report_bundle.get("overall_comparison", []))
        comp_csv = self.reports_dir / f"{prefix}_comparison.csv"
        comp_df.to_csv(comp_csv, index=False)
        paths["comparison_csv"] = str(comp_csv)

        cat_df = pd.DataFrame(report_bundle.get("fault_category_report", []))
        cat_csv = self.reports_dir / f"{prefix}_fault_categories.csv"
        cat_df.to_csv(cat_csv, index=False)
        paths["fault_categories_csv"] = str(cat_csv)

        delay_df = pd.DataFrame(report_bundle.get("detection_delay_report", []))
        delay_csv = self.reports_dir / f"{prefix}_detection_delay.csv"
        delay_df.to_csv(delay_csv, index=False)
        paths["detection_delay_csv"] = str(delay_csv)

        fa_df = pd.DataFrame(report_bundle.get("false_alert_report", []))
        fa_csv = self.reports_dir / f"{prefix}_false_alerts.csv"
        fa_df.to_csv(fa_csv, index=False)
        paths["false_alerts_csv"] = str(fa_csv)

        return paths
