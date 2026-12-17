"""Reproducible chronological ML training pipeline for SENTINEL BANK.

Trains:
1. Isolation Forest (primary unsupervised anomaly detector)
2. Local Outlier Factor (LOF novelty=True supporting local density detector)
3. Random Forest (supervised comparison model when verified labels exist)
4. Statistical Robust MAD baseline

Produces versioned joblib pipelines, SHA-256 checksums, validation/test evaluation
metrics, FOREN.pptx walkthrough verification, and a NIST AI RMF aligned Model Card.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from sentinel_ml.datasets import (
    generate_foren_pptx_walkthrough,
    generate_synthetic_banking_dataset,
    load_harmonized_external_csv,
)
from sentinel_ml.evaluate import calibrate_f1_threshold, evaluate_binary_predictions
from sentinel_ml.explain import build_reason_codes_and_narrative, compute_feature_contributions
from sentinel_ml.features import FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION, compute_features_batch
from sentinel_ml.verification import verify_transaction_dataset


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_score(raw: float, low_q: float, high_q: float) -> float:
    """Map raw anomaly score smoothly into [0, 1] using training/validation quantile bounds."""
    span = max(high_q - low_q, 1e-6)
    return float(np.clip((raw - low_q) / span, 0.0, 1.0))


def train_sentinel_models(
    *,
    output_dir: str | Path,
    version: str = "v1.0.0",
    n_rows: int = 50_000,
    seed: int = 42,
    external_csv: str | None = None,
    external_kind: str | None = None,
) -> dict[str, Any]:
    out_root = Path(output_dir)
    version_dir = out_root / version
    version_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load or generate dataset
    if external_csv and external_kind:
        raw_df = load_harmonized_external_csv(external_csv, external_kind)  # type: ignore[arg-type]
    else:
        raw_df = generate_synthetic_banking_dataset(n_rows=n_rows, seed=seed)

    # 2. Data verification report
    df, verif_report = verify_transaction_dataset(raw_df, min_rows=20_000, allow_small_for_test=n_rows < 20_000)

    # 3. Leakage-safe chronological feature engineering
    X_all, _contexts = compute_features_batch(df, exclude_fraud_from_baseline=True)
    y_all = df["is_fraud"].fillna(0).astype(int).to_numpy()

    # 4. Chronological 70% Train / 15% Validation / 15% Test split (zero future leakage)
    n_total = len(X_all)
    train_end = int(n_total * 0.70)
    val_end = int(n_total * 0.85)

    X_train, y_train = X_all.iloc[:train_end], y_all[:train_end]
    X_val, y_val = X_all.iloc[train_end:val_end], y_all[train_end:val_end]
    X_test, y_test = X_all.iloc[val_end:], y_all[val_end:]

    # Fit unsupervised models strictly on legitimate historical transactions in the training window
    X_train_legit = X_train[y_train == 0]
    if len(X_train_legit) < 100:
        X_train_legit = X_train

    # 5A. Primary Model: Isolation Forest
    iforest_pipe = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", RobustScaler()),
            (
                "detector",
                IsolationForest(
                    n_estimators=250,
                    max_samples=min(2048, len(X_train_legit)),
                    contamination="auto",
                    random_state=seed,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    iforest_pipe.fit(X_train_legit)

    # Higher -score_samples = more anomalous
    if_raw_train = -iforest_pipe.score_samples(X_train)
    if_raw_val = -iforest_pipe.score_samples(X_val)
    if_raw_test = -iforest_pipe.score_samples(X_test)

    if_low_q = float(np.quantile(if_raw_train[y_train == 0], 0.10))
    if_high_q = float(np.quantile(if_raw_val, 0.995))

    if_norm_val = np.array([normalize_score(v, if_low_q, if_high_q) for v in if_raw_val])
    if_norm_test = np.array([normalize_score(v, if_low_q, if_high_q) for v in if_raw_test])
    if_thresh_norm = calibrate_f1_threshold(y_val, if_norm_val, min_precision=0.35)

    # 5B. Supporting Model: Local Outlier Factor (novelty=True for unseen transactions)
    lof_cap = min(12_000, len(X_train_legit))
    X_lof_fit = X_train_legit.sample(n=lof_cap, random_state=seed) if len(X_train_legit) > lof_cap else X_train_legit
    lof_pipe = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", RobustScaler()),
            (
                "detector",
                LocalOutlierFactor(
                    n_neighbors=35,
                    novelty=True,
                    contamination="auto",
                    n_jobs=-1,
                ),
            ),
        ]
    )
    lof_pipe.fit(X_lof_fit)

    lof_raw_train = -lof_pipe.score_samples(X_train_legit.iloc[: min(4000, len(X_train_legit))])
    lof_raw_val = -lof_pipe.score_samples(X_val)
    lof_raw_test = -lof_pipe.score_samples(X_test)

    lof_low_q = float(np.quantile(lof_raw_train, 0.10))
    lof_high_q = float(np.quantile(lof_raw_val, 0.995))

    lof_norm_val = np.array([normalize_score(v, lof_low_q, lof_high_q) for v in lof_raw_val])
    lof_norm_test = np.array([normalize_score(v, lof_low_q, lof_high_q) for v in lof_raw_test])
    lof_thresh_norm = calibrate_f1_threshold(y_val, lof_norm_val, min_precision=0.25)

    # 5C. Supervised Comparison: Random Forest
    rf_pipe = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", RobustScaler()),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=180,
                    max_depth=14,
                    class_weight="balanced",
                    random_state=seed,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    rf_pipe.fit(X_train, y_train)
    rf_prob_val = rf_pipe.predict_proba(X_val)[:, 1]
    rf_prob_test = rf_pipe.predict_proba(X_test)[:, 1]
    rf_thresh = calibrate_f1_threshold(y_val, rf_prob_val, min_precision=0.50)

    # 5D. Statistical Robust MAD Baseline
    stat_val = np.clip(
        0.55 * np.clip(X_val["robust_amount_zscore"].to_numpy() / 12.0, 0.0, 1.0)
        + 0.25 * np.clip(X_val["tx_count_5m"].to_numpy() / 3.0, 0.0, 1.0)
        + 0.20 * X_val["device_novelty"].to_numpy(),
        0.0,
        1.0,
    )
    stat_test = np.clip(
        0.55 * np.clip(X_test["robust_amount_zscore"].to_numpy() / 12.0, 0.0, 1.0)
        + 0.25 * np.clip(X_test["tx_count_5m"].to_numpy() / 3.0, 0.0, 1.0)
        + 0.20 * X_test["device_novelty"].to_numpy(),
        0.0,
        1.0,
    )
    stat_thresh = calibrate_f1_threshold(y_val, stat_val, min_precision=0.35)

    # 6. Evaluate all models on untouched test partition
    eval_results = {
        "validation": {
            "isolation_forest": evaluate_binary_predictions(y_val, if_norm_val, if_thresh_norm, "IsolationForest", "validation"),
            "lof_novelty": evaluate_binary_predictions(y_val, lof_norm_val, lof_thresh_norm, "LocalOutlierFactor", "validation"),
            "random_forest": evaluate_binary_predictions(y_val, rf_prob_val, rf_thresh, "RandomForest", "validation"),
            "statistical_mad": evaluate_binary_predictions(y_val, stat_val, stat_thresh, "StatisticalMAD", "validation"),
        },
        "test": {
            "isolation_forest": evaluate_binary_predictions(y_test, if_norm_test, if_thresh_norm, "IsolationForest", "test"),
            "lof_novelty": evaluate_binary_predictions(y_test, lof_norm_test, lof_thresh_norm, "LocalOutlierFactor", "test"),
            "random_forest": evaluate_binary_predictions(y_test, rf_prob_test, rf_thresh, "RandomForest", "test"),
            "statistical_mad": evaluate_binary_predictions(y_test, stat_test, stat_thresh, "StatisticalMAD", "test"),
        },
    }

    # 7. Verify FOREN.pptx walkthrough (1000, 1500, 2000, 1200 -> 80000)
    pptx_df = generate_foren_pptx_walkthrough()
    pptx_X, pptx_ctx = compute_features_batch(pptx_df, exclude_fraud_from_baseline=False)
    pptx_if_raw = -iforest_pipe.score_samples(pptx_X)
    pptx_if_norm = [round(normalize_score(float(v), if_low_q, if_high_q), 4) for v in pptx_if_raw]
    pptx_lof_norm = [round(normalize_score(float(-v), lof_low_q, lof_high_q), 4) for v in lof_pipe.score_samples(pptx_X)]
    pptx_rf_prob = [round(float(v), 4) for v in rf_pipe.predict_proba(pptx_X)[:, 1]]

    last_feat = pptx_X.iloc[-1].to_dict()
    last_reasons, last_narrative, _ = build_reason_codes_and_narrative(
        amount=float(pptx_df.iloc[-1]["amount"]),
        currency="INR",
        features=last_feat,
        context=pptx_ctx[-1],
    )
    pptx_walkthrough = {
        "transactions": [
            {
                "event_id": pptx_df.iloc[i]["source_event_id"],
                "amount_inr": float(pptx_df.iloc[i]["amount"]),
                "isolation_forest_score": pptx_if_norm[i],
                "lof_score": pptx_lof_norm[i],
                "random_forest_score": pptx_rf_prob[i],
                "insufficient_history": bool(pptx_ctx[i]["insufficient_history"]),
            }
            for i in range(len(pptx_df))
        ],
        "final_tx_reasons": last_reasons,
        "final_tx_explanation": last_narrative,
        "final_tx_top_contributions": compute_feature_contributions(iforest_pipe, last_feat, top_k=5),
    }

    # 8. Persist artifacts & checksums
    if_path = version_dir / "isolation_forest.joblib"
    lof_path = version_dir / "lof_novelty.joblib"
    rf_path = version_dir / "random_forest.joblib"
    joblib.dump(iforest_pipe, if_path, compress=3)
    joblib.dump(lof_pipe, lof_path, compress=3)
    joblib.dump(rf_pipe, rf_path, compress=3)

    checksums = {
        "isolation_forest.joblib": _sha256_file(if_path),
        "lof_novelty.joblib": _sha256_file(lof_path),
        "random_forest.joblib": _sha256_file(rf_path),
    }

    trained_at = datetime.now(timezone.utc).isoformat()
    medium_thresh = round(float(max(0.40, if_thresh_norm * 0.72)), 4)
    high_thresh = round(float(max(medium_thresh + 0.12, if_thresh_norm)), 4)

    metadata = {
        "model_version": version,
        "trained_at": trained_at,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_columns": FEATURE_COLUMNS,
        "dataset_verification": verif_report.to_dict(),
        "split_sizes": {
            "train": int(len(X_train)),
            "validation": int(len(X_val)),
            "test": int(len(X_test)),
        },
        "normalization_bounds": {
            "isolation_forest": {"low_q": if_low_q, "high_q": if_high_q},
            "lof_novelty": {"low_q": lof_low_q, "high_q": lof_high_q},
        },
        "thresholds": {
            "medium_risk": medium_thresh,
            "high_risk": high_thresh,
            "isolation_forest_calibrated": round(float(if_thresh_norm), 4),
            "lof_calibrated": round(float(lof_thresh_norm), 4),
            "random_forest_calibrated": round(float(rf_thresh), 4),
            "statistical_mad_calibrated": round(float(stat_thresh), 4),
        },
        "checksums_sha256": checksums,
        "foren_pptx_walkthrough": pptx_walkthrough,
    }

    model_card = {
        "model_name": "SENTINEL BANK Hybrid Anomaly & Fraud Risk Engine",
        "model_version": version,
        "owner": "SENTINEL BANK Academic Cyber & Fraud ML Team",
        "intended_use": (
            "Surface anomalous synthetic banking transactions for human analyst review "
            "and cyber forensic triage."
        ),
        "prohibited_use": (
            "Do NOT use as autonomous proof of criminal intent, automated account seizure, "
            "credit underwriting, or live core-banking enforcement."
        ),
        "algorithms": {
            "primary": "IsolationForest (unsupervised, fitted on benign training window)",
            "supporting_local": "LocalOutlierFactor (novelty=True, local density comparison)",
            "supervised_comparison": "RandomForestClassifier (balanced class weights, labeled benchmark)",
            "statistical_baseline": "Customer rolling median & MAD z-score",
        },
        "score_interpretation": (
            "Normalized score in [0, 1] reflects relative outlier isolation depth / deviation; "
            "it is NOT a calibrated probability of fraud."
        ),
        "evaluation_test": eval_results["test"],
        "limitations": [
            "Trained on synthetic multi-scenario INR transaction telemetry (not real bank production records).",
            "Customers with fewer than 5 prior transactions are marked 'insufficient_history' to avoid overconfident scoring.",
            "IP geolocation/region signals are coarse and can be affected by VPNs or travel.",
        ],
        "nist_ai_rmf_alignment": {
            "govern": "Versioned artifacts, SHA-256 integrity checks, prohibited-use boundaries, and human oversight policy.",
            "map": "Explicit feature provenance, missingness indicators, and synthetic data disclosure.",
            "measure": "Chronological split with PR-AUC, F1, Recall, Precision, FPR, and confusion matrix.",
            "manage": "Alert bands route to analyst queue; false-positive feedback creates new review records without erasing model outputs.",
        },
    }

    (version_dir / "metadata.json").write_text(json.dumps(metadata, indent=2))
    (version_dir / "evaluation_report.json").write_text(json.dumps(eval_results, indent=2))
    (version_dir / "model_card.json").write_text(json.dumps(model_card, indent=2))
    (out_root / "latest.json").write_text(json.dumps({"active_version": version, "updated_at": trained_at}, indent=2))

    return {
        "version": version,
        "version_dir": str(version_dir),
        "verification": verif_report.to_dict(),
        "evaluation": eval_results,
        "foren_pptx_walkthrough": pptx_walkthrough,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SENTINEL BANK hybrid ML models")
    parser.add_argument("--n-rows", type=int, default=50_000, help="Synthetic transaction count (>=20,000 recommended)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--version", type=str, default="v1.0.0")
    parser.add_argument("--output-dir", type=str, default="ml/artifacts")
    parser.add_argument("--external-csv", type=str, default=None)
    parser.add_argument("--external-kind", type=str, choices=["ulb", "paysim", "banksim", "ieee_cis"], default=None)
    args = parser.parse_args()

    result = train_sentinel_models(
        output_dir=args.output_dir,
        version=args.version,
        n_rows=args.n_rows,
        seed=args.seed,
        external_csv=args.external_csv,
        external_kind=args.external_kind,
    )
    print(json.dumps(result["evaluation"]["test"], indent=2))
    print("FOREN.pptx final tx scores:", result["foren_pptx_walkthrough"]["transactions"][-1])


if __name__ == "__main__":
    main()
