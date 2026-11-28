"""Classification Metrics for Anomaly Detection Evaluation (Phase 7)."""

from __future__ import annotations

from typing import Any, Sequence

from sklearn.metrics import balanced_accuracy_score, matthews_corrcoef

from evaluation.dataset_builder import EvaluationRow


def _safe_div(num: float, den: float) -> tuple[float, bool]:
    """Divide safely, returning (0.0, True) when denominator is zero."""
    if den == 0:
        return 0.0, True
    return float(num / den), False


def compute_classification_metrics(
    rows: Sequence[EvaluationRow],
) -> dict[str, Any]:
    """Compute confusion matrix and binary/per-class classification metrics.

    Only evaluates rows where `is_labeled=True` and `ground_truth_anomaly is not None`.
    Division-by-zero is handled safely (metric set to 0.0 and recorded in
    `undefined_metrics`). Missing classes are explicitly reported.
    """
    labeled = [r for r in rows if r.is_labeled and r.ground_truth_anomaly is not None]
    n_obs = len(labeled)
    if n_obs == 0:
        return {
            "evaluated_observations": 0,
            "tp": 0,
            "tn": 0,
            "fp": 0,
            "fn": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1_score": 0.0,
            "accuracy": 0.0,
            "specificity": 0.0,
            "false_positive_rate": 0.0,
            "false_negative_rate": 0.0,
            "balanced_accuracy": 0.0,
            "matthews_corrcoef": 0.0,
            "per_class": {},
            "missing_classes": ["NORMAL", "ANOMALY"],
            "undefined_metrics": ["all"],
        }

    y_true = [1 if r.ground_truth_anomaly else 0 for r in labeled]
    y_pred = [1 if r.predicted_anomaly else 0 for r in labeled]

    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    undefined: list[str] = []
    precision, u_prec = _safe_div(tp, tp + fp)
    recall, u_rec = _safe_div(tp, tp + fn)
    f1, u_f1 = _safe_div(2.0 * precision * recall, precision + recall)
    accuracy, _ = _safe_div(tp + tn, n_obs)
    specificity, u_spec = _safe_div(tn, tn + fp)
    fpr, u_fpr = _safe_div(fp, fp + tn)
    fnr, u_fnr = _safe_div(fn, fn + tp)

    for name, flag in (
        ("precision", u_prec),
        ("recall", u_rec),
        ("f1_score", u_f1),
        ("specificity", u_spec),
        ("false_positive_rate", u_fpr),
        ("false_negative_rate", u_fnr),
    ):
        if flag:
            undefined.append(name)

    missing_classes: list[str] = []
    if (tp + fn) == 0:
        missing_classes.append("ANOMALY")
    if (tn + fp) == 0:
        missing_classes.append("NORMAL")

    if len(set(y_true)) < 2:
        bal_acc = accuracy
        mcc = 0.0
        undefined.append("matthews_corrcoef")
    else:
        bal_acc = float(balanced_accuracy_score(y_true, y_pred))
        mcc = float(matthews_corrcoef(y_true, y_pred))

    # Per-class precision & recall (NORMAL vs ANOMALY)
    normal_prec, _ = _safe_div(tn, tn + fn)
    normal_rec, _ = _safe_div(tn, tn + fp)
    per_class: dict[str, dict[str, Any]] = {
        "NORMAL": {
            "support": tn + fp,
            "precision": round(normal_prec, 6),
            "recall": round(normal_rec, 6),
        },
        "ANOMALY": {
            "support": tp + fn,
            "precision": round(precision, 6),
            "recall": round(recall, 6),
        },
    }

    return {
        "evaluated_observations": n_obs,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1_score": round(f1, 6),
        "accuracy": round(accuracy, 6),
        "specificity": round(specificity, 6),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 6),
        "balanced_accuracy": round(bal_acc, 6),
        "matthews_corrcoef": round(mcc, 6),
        "per_class": per_class,
        "missing_classes": missing_classes,
        "undefined_metrics": undefined,
    }
