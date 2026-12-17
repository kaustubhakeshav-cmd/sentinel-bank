"""Unit tests for leakage-safe feature engineering, dataset verification, FOREN.pptx walkthrough, and ML scoring."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pandas as pd

from sentinel_ml.datasets import generate_foren_pptx_walkthrough, generate_synthetic_banking_dataset
from sentinel_ml.features import FEATURE_COLUMNS, compute_features_batch, compute_features_for_event
from sentinel_ml.verification import verify_transaction_dataset


def test_verification_cleans_duplicates_and_invalid_rows():
    df = generate_synthetic_banking_dataset(n_rows=300, n_customers=15, seed=7)
    # Inject duplicate, negative amount, and null timestamp
    dup = df.iloc[[0]].copy()
    bad_amt = df.iloc[[1]].copy()
    bad_amt["source_event_id"] = "BAD-AMT"
    bad_amt["amount"] = -50.0
    bad_ts = df.iloc[[2]].copy()
    bad_ts["source_event_id"] = "BAD-TS"
    bad_ts["occurred_at"] = None

    dirty = pd.concat([df, dup, bad_amt, bad_ts], ignore_index=True)
    clean, report = verify_transaction_dataset(dirty, min_rows=200, allow_small_for_test=True)

    assert report.duplicate_event_ids == 1
    assert report.invalid_amount_count == 1
    assert report.null_timestamp_count == 1
    assert len(clean) == 300
    assert report.passed is True


def test_leakage_safe_rolling_features_ignore_future_transactions():
    t0 = datetime(2026, 10, 1, 10, 0, 0, tzinfo=timezone.utc)
    candidate = {
        "amount": 1500.0,
        "occurred_at": t0,
        "device_id": "dev-1",
        "channel": "UPI",
        "location_bucket": "IN-MH",
        "counterparty_ref_masked": "MERCH-A",
    }
    # History contains strictly future huge anomalies that MUST NOT leak into candidate features
    history = [
        {
            "amount": 95000.0,
            "occurred_at": t0 + timedelta(hours=1),
            "device_id": "dev-1",
            "channel": "NEFT",
            "location_bucket": "SIM-FOREIGN-EU",
            "counterparty_ref_masked": "MULE-1",
        },
        {
            "amount": 1200.0,
            "occurred_at": t0 - timedelta(days=1),
            "device_id": "dev-1",
            "channel": "UPI",
            "location_bucket": "IN-MH",
            "counterparty_ref_masked": "MERCH-A",
        },
    ]

    res = compute_features_for_event(history, candidate)
    assert res["context"]["prior_tx_count"] == 1
    assert res["context"]["customer_median_amount"] == 1200.0
    assert res["features"]["device_novelty"] == 0.0
    assert res["features"]["location_deviation"] == 0.0


def test_foren_pptx_walkthrough_flags_80000_inr_with_low_history_caveat():
    from app.domains.detection.scoring import scoring_service

    df = generate_foren_pptx_walkthrough()
    assert list(df["amount"]) == [1000.0, 1500.0, 2000.0, 1200.0, 80000.0]

    X, contexts = compute_features_batch(df, exclude_fraud_from_baseline=False)
    assert list(X.columns) == FEATURE_COLUMNS
    assert contexts[-1]["insufficient_history"] is True
    assert contexts[-1]["prior_tx_count"] == 4

    history = df.iloc[:4].to_dict(orient="records")
    cand = df.iloc[4].to_dict()
    score_res = scoring_service.score_transaction(history_records=history, candidate=cand)

    assert score_res["risk_band"] == "high"
    assert "AMOUNT_SPIKE" in score_res["reason_codes"]
    assert "INSUFFICIENT_HISTORY" in score_res["reason_codes"]
    assert len(score_res["feature_contributions"]) >= 2


def test_scoring_service_graceful_fallback_when_unavailable():
    from app.domains.detection.scoring import ModelScoringService

    svc = ModelScoringService.__new__(ModelScoringService)
    svc.loaded = False
    svc.load_error = "Simulated missing artifact"
    svc.iforest = None
    svc.lof = None
    svc.rf = None

    res = svc.score_transaction(
        history_records=[],
        candidate={
            "amount": 5000.0,
            "currency": "INR",
            "occurred_at": datetime.now(timezone.utc),
            "channel": "UPI",
        },
    )
    assert res["risk_band"] == "scoring_unavailable"
    assert "ML_SERVICE_UNAVAILABLE" in res["reason_codes"]
