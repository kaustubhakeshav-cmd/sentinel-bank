"""Imbalance-aware evaluation metrics for anomaly & fraud detection models."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_binary_predictions(
    y_true: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    model_name: str,
    split_name: str,
) -> dict[str, Any]:
    """Compute precision, recall, F1, PR-AUC, ROC-AUC, FPR, FNR, and confusion matrix.

    Deliberately avoids reporting accuracy as a headline metric due to severe class imbalance.
    """
    y_arr = np.asarray(y_true, dtype=int)
    s_arr = np.asarray(scores, dtype=float)
    y_pred = (s_arr >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_arr, y_pred, labels=[0, 1]).ravel()

    precision = float(precision_score(y_arr, y_pred, zero_division=0))
    recall = float(recall_score(y_arr, y_pred, zero_division=0))
    f1 = float(f1_score(y_arr, y_pred, zero_division=0))
    fpr = float(fp / max(fp + tn, 1))
    fnr = float(fn / max(fn + tp, 1))

    has_both_classes = len(np.unique(y_arr)) == 2
    pr_auc = float(average_precision_score(y_arr, s_arr)) if has_both_classes else 0.0
    roc_auc = float(roc_auc_score(y_arr, s_arr)) if has_both_classes else 0.0

    return {
        "model_name": model_name,
        "split": split_name,
        "n_samples": int(len(y_arr)),
        "positives": int(y_arr.sum()),
        "prevalence": round(float(y_arr.mean()), 6),
        "threshold": round(float(threshold), 6),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }


def calibrate_f1_threshold(
    y_val: np.ndarray,
    scores_val: np.ndarray,
    min_precision: float = 0.25,
) -> float:
    """Select an operational alert threshold on validation scores balancing recall and review load."""
    y_arr = np.asarray(y_val, dtype=int)
    s_arr = np.asarray(scores_val, dtype=float)
    if len(np.unique(y_arr)) < 2:
        return float(np.quantile(s_arr, 0.975))

    candidates = np.unique(np.quantile(s_arr, np.linspace(0.85, 0.999, 80)))
    best_thresh = float(candidates[len(candidates) // 2])
    best_f1 = -1.0

    for thr in candidates:
        preds = (s_arr >= thr).astype(int)
        prec = precision_score(y_arr, preds, zero_division=0)
        f1 = f1_score(y_arr, preds, zero_division=0)
        if prec >= min_precision and f1 > best_f1:
            best_f1 = f1
            best_thresh = float(thr)

    if best_f1 < 0:
        # Fall back to best unconstrained F1 across candidates
        for thr in candidates:
            preds = (s_arr >= thr).astype(int)
            f1 = f1_score(y_arr, preds, zero_division=0)
            if f1 > best_f1:
                best_f1 = f1
                best_thresh = float(thr)

    return best_thresh
