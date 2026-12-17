"""Evidence-backed feature contribution & plain-language explainability for anomaly scores."""

from __future__ import annotations

from typing import Any

import pandas as pd

from sentinel_ml.features import FEATURE_COLUMNS


HUMAN_LABELS: dict[str, str] = {
    "log1p_amount": "Transaction amount scale",
    "amount_to_customer_median_ratio": "Amount vs customer median ratio",
    "robust_amount_zscore": "Amount statistical deviation (MAD z-score)",
    "tx_count_5m": "5-minute transfer burst count",
    "tx_count_1h": "1-hour transaction velocity",
    "tx_count_24h": "24-hour transaction velocity",
    "amount_sum_1h_log1p": "1-hour cumulative spend",
    "seconds_since_last_tx_log1p": "Short interval since previous transaction",
    "hour_sin": "Time-of-day pattern (sine)",
    "hour_cos": "Time-of-day pattern (cosine)",
    "is_unusual_hour": "Unusual night/off-peak hour",
    "is_weekend": "Weekend activity indicator",
    "device_novelty": "Unseen or newly observed device",
    "channel_novelty": "Unusual banking channel",
    "location_deviation": "Region / location change",
    "location_missing": "Missing location telemetry",
    "is_new_beneficiary": "New / first-time beneficiary",
    "history_tx_count_log1p": "Customer baseline maturity",
}

BASELINE_DEFAULTS: dict[str, float] = {
    "amount_to_customer_median_ratio": 1.0,
    "robust_amount_zscore": 0.0,
    "tx_count_5m": 0.0,
    "tx_count_1h": 0.0,
    "tx_count_24h": 1.0,
    "amount_sum_1h_log1p": 0.0,
    "seconds_since_last_tx_log1p": 10.5,
    "is_unusual_hour": 0.0,
    "device_novelty": 0.0,
    "channel_novelty": 0.0,
    "location_deviation": 0.0,
    "is_new_beneficiary": 0.0,
}


def compute_feature_contributions(
    iforest_pipeline: Any,
    features: dict[str, float],
    top_k: int = 6,
) -> list[dict[str, Any]]:
    """Estimate per-feature contribution via single-feature baseline perturbation on Isolation Forest.

    NOTE: Perturbation approximations describe sensitivity of the anomaly detector relative
    to neutral feature defaults; they are not causal proof of intent.
    """
    base_row = pd.DataFrame([[features[c] for c in FEATURE_COLUMNS]], columns=FEATURE_COLUMNS)
    # Higher -score_samples = more anomalous
    base_anom = float(-iforest_pipeline.score_samples(base_row)[0])

    contributions: list[dict[str, Any]] = []
    for col, neutral_val in BASELINE_DEFAULTS.items():
        if abs(features[col] - neutral_val) < 1e-6:
            continue
        perturbed = base_row.copy()
        perturbed[col] = neutral_val
        pert_anom = float(-iforest_pipeline.score_samples(perturbed)[0])
        delta = base_anom - pert_anom
        contributions.append(
            {
                "feature": col,
                "label": HUMAN_LABELS.get(col, col),
                "observed_value": round(float(features[col]), 4),
                "baseline_reference": round(float(neutral_val), 4),
                "contribution_delta": round(float(delta), 5),
                "direction": "increases_risk" if delta > 0 else "reduces_risk",
            }
        )

    contributions.sort(key=lambda item: abs(item["contribution_delta"]), reverse=True)
    return contributions[:top_k]


def build_reason_codes_and_narrative(
    *,
    amount: float,
    currency: str,
    features: dict[str, float],
    context: dict[str, Any],
) -> tuple[list[str], str, str]:
    """Generate deterministic, evidence-backed reason codes and analyst/customer explanations."""
    reasons: list[str] = []
    evidence_clauses: list[str] = []
    customer_clauses: list[str] = []

    median_amt = float(context.get("customer_median_amount", 1500.0))
    ratio = float(features.get("amount_to_customer_median_ratio", 1.0))
    zscore = float(features.get("robust_amount_zscore", 0.0))
    prior_count = int(context.get("prior_tx_count", 0))

    if context.get("insufficient_history"):
        reasons.append("INSUFFICIENT_HISTORY")
        evidence_clauses.append(
            f"Customer has limited prior history ({prior_count} transactions; <5 baseline threshold), so confidence is marked low."
        )

    if zscore >= 4.0 or ratio >= 5.0:
        reasons.append("AMOUNT_SPIKE")
        evidence_clauses.append(
            f"Amount {currency} {amount:,.2f} is {ratio:.1f}x the customer's prior rolling median ({currency} {median_amt:,.2f}, robust z={zscore:.1f})."
        )
        customer_clauses.append("the payment amount is much higher than your typical activity")

    if features.get("tx_count_5m", 0) >= 3 or features.get("tx_count_1h", 0) >= 10:
        reasons.append("VELOCITY_BURST")
        evidence_clauses.append(
            f"Elevated transfer velocity: {int(features['tx_count_5m'])} transactions in prior 5 min and {int(features['tx_count_1h'])} in prior 1 hour."
        )
        customer_clauses.append("multiple transfers occurred in a short timeframe")

    if features.get("device_novelty", 0) >= 0.9:
        reasons.append("NEW_DEVICE")
        evidence_clauses.append("Initiated from a device identifier not observed in prior trusted customer history.")
        customer_clauses.append("it came from a newly observed device")

    if features.get("location_deviation", 0) >= 0.9:
        reasons.append("LOCATION_CHANGE")
        evidence_clauses.append(
            f"Location bucket changed compared to immediately prior activity ({context.get('last_location') or 'unknown'})."
        )
        customer_clauses.append("the region differed from your recent login location")
    elif features.get("location_missing", 0) >= 0.9:
        reasons.append("LOCATION_UNAVAILABLE")

    if features.get("is_unusual_hour", 0) >= 0.9:
        reasons.append("UNUSUAL_HOUR")
        evidence_clauses.append(
            f"Occurred during an off-peak hour ({context.get('hour_utc')}:00 UTC) rare in prior customer activity."
        )
        customer_clauses.append("it occurred at an unusual time of day")

    if features.get("channel_novelty", 0) >= 0.9:
        reasons.append("NEW_CHANNEL")
        evidence_clauses.append("Submitted over a banking channel not previously used by this customer.")

    if features.get("is_new_beneficiary", 0) >= 0.9:
        reasons.append("NEW_BENEFICIARY")
        evidence_clauses.append("Destination counterparty has not appeared in prior historical transfers.")

    if not evidence_clauses:
        analyst_text = (
            f"Transaction of {currency} {amount:,.2f} aligns closely with the customer's prior median "
            f"({currency} {median_amt:,.2f}) across {prior_count} prior observations."
        )
    else:
        analyst_text = (
            " ".join(evidence_clauses)
            + " Note: anomaly signals warrant human review and are not proof of fraud."
        )

    if customer_clauses:
        customer_text = (
            "We noticed a payment that differs from your usual activity because "
            + ", and ".join(customer_clauses)
            + ". Please confirm whether you recognize this transaction."
        )
    else:
        customer_text = "This activity appears consistent with your usual banking pattern."

    return reasons, analyst_text, customer_text
