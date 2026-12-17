"""Leakage-safe chronological feature engineering shared across training and live inference.

Every feature for transaction T_i is computed strictly from transactions T_j where
occurred_at(T_j) < occurred_at(T_i) for the same customer_id.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from typing import Any, Iterable

import numpy as np
import pandas as pd

FEATURE_SCHEMA_VERSION = "1.0.0"

FEATURE_COLUMNS: list[str] = [
    "log1p_amount",
    "amount_to_customer_median_ratio",
    "robust_amount_zscore",
    "tx_count_5m",
    "tx_count_1h",
    "tx_count_24h",
    "amount_sum_1h_log1p",
    "seconds_since_last_tx_log1p",
    "hour_sin",
    "hour_cos",
    "is_unusual_hour",
    "is_weekend",
    "device_novelty",
    "channel_novelty",
    "location_deviation",
    "location_missing",
    "is_new_beneficiary",
    "history_tx_count_log1p",
]


def _median_and_mad(values: list[float]) -> tuple[float, float]:
    if not values:
        return 1500.0, 500.0
    arr = np.asarray(values, dtype=float)
    med = float(np.median(arr))
    mad = float(np.median(np.abs(arr - med)))
    return med, max(1.4826 * mad, 250.0)


@dataclass
class CustomerRollingState:
    """Strictly causal rolling behavioural profile for one customer."""

    amounts: deque[float] = field(default_factory=lambda: deque(maxlen=120))
    recent_events: deque[tuple[float, float]] = field(default_factory=lambda: deque(maxlen=300))  # (ts, amount)
    hours_hist: list[int] = field(default_factory=lambda: [0] * 24)
    seen_devices: set[str] = field(default_factory=set)
    seen_channels: set[str] = field(default_factory=set)
    seen_beneficiaries: set[str] = field(default_factory=set)
    last_ts: float | None = None
    last_location: str | None = None
    total_count: int = 0

    def compute_features(
        self,
        *,
        amount: float,
        occurred_at: datetime,
        device_id: str | None,
        channel: str | None,
        location_bucket: str | None,
        counterparty: str | None,
    ) -> dict[str, Any]:
        """Compute leakage-safe features BEFORE updating state with this transaction."""
        ts = occurred_at.astimezone(timezone.utc).timestamp()

        # Baseline amount stats from strictly prior transactions
        if self.total_count >= 1:
            med, scale = _median_and_mad(list(self.amounts))
        else:
            med, scale = 1500.0, 750.0

        ratio = float(np.clip(amount / max(med, 100.0), 0.01, 200.0))
        robust_z = float(np.clip((amount - med) / scale, -10.0, 80.0))

        # Prune events older than 24h for window calculations
        cutoff_24h = ts - 86400.0
        while self.recent_events and self.recent_events[0][0] < cutoff_24h:
            self.recent_events.popleft()

        cutoff_1h = ts - 3600.0
        cutoff_5m = ts - 300.0
        cnt_5m = 0
        cnt_1h = 0
        cnt_24h = 0
        sum_1h = 0.0
        for ev_ts, ev_amt in self.recent_events:
            if ev_ts < ts:
                cnt_24h += 1
                if ev_ts >= cutoff_1h:
                    cnt_1h += 1
                    sum_1h += ev_amt
                    if ev_ts >= cutoff_5m:
                        cnt_5m += 1

        sec_since_last = max(0.0, ts - self.last_ts) if self.last_ts is not None else 86400.0

        dt_utc = occurred_at.astimezone(timezone.utc)
        hour = dt_utc.hour
        hour_sin = math.sin(2.0 * math.pi * hour / 24.0)
        hour_cos = math.cos(2.0 * math.pi * hour / 24.0)
        is_weekend = 1.0 if dt_utc.weekday() >= 5 else 0.0

        # Unusual hour relative to customer's prior distribution
        if self.total_count >= 5:
            hour_share = self.hours_hist[hour] / max(sum(self.hours_hist), 1)
            is_unusual_hour = 1.0 if (hour_share < 0.03 and hour in (0, 1, 2, 3, 4, 5)) else 0.0
        else:
            is_unusual_hour = 1.0 if hour in (0, 1, 2, 3, 4) else 0.0

        # Device novelty (0.5 if missing so missingness isn't confused with trusted device)
        if not device_id:
            device_novelty = 0.5
        elif self.total_count == 0:
            device_novelty = 0.0
        else:
            device_novelty = 0.0 if device_id in self.seen_devices else 1.0

        if not channel or self.total_count == 0:
            channel_novelty = 0.0
        else:
            channel_novelty = 0.0 if channel in self.seen_channels else 1.0

        if not location_bucket or str(location_bucket).upper() in ("NONE", "NAN", "MISSING"):
            location_missing = 1.0
            location_deviation = 0.0
        else:
            location_missing = 0.0
            if self.last_location is None:
                location_deviation = 0.0
            else:
                location_deviation = 0.0 if str(location_bucket) == self.last_location else 1.0

        if not counterparty or self.total_count == 0:
            is_new_beneficiary = 0.0
        else:
            is_new_beneficiary = 0.0 if counterparty in self.seen_beneficiaries else 1.0

        features = {
            "log1p_amount": float(math.log1p(max(amount, 0.0))),
            "amount_to_customer_median_ratio": ratio,
            "robust_amount_zscore": robust_z,
            "tx_count_5m": float(cnt_5m),
            "tx_count_1h": float(cnt_1h),
            "tx_count_24h": float(cnt_24h),
            "amount_sum_1h_log1p": float(math.log1p(max(sum_1h, 0.0))),
            "seconds_since_last_tx_log1p": float(math.log1p(sec_since_last)),
            "hour_sin": float(hour_sin),
            "hour_cos": float(hour_cos),
            "is_unusual_hour": float(is_unusual_hour),
            "is_weekend": float(is_weekend),
            "device_novelty": float(device_novelty),
            "channel_novelty": float(channel_novelty),
            "location_deviation": float(location_deviation),
            "location_missing": float(location_missing),
            "is_new_beneficiary": float(is_new_beneficiary),
            "history_tx_count_log1p": float(math.log1p(self.total_count)),
        }

        context = {
            "customer_median_amount": round(med, 2),
            "customer_mad_scale": round(scale, 2),
            "prior_tx_count": self.total_count,
            "insufficient_history": self.total_count < 5,
            "last_location": self.last_location,
            "seconds_since_last_tx": round(sec_since_last, 1),
            "hour_utc": hour,
            "tx_count_5m": cnt_5m,
            "tx_count_1h": cnt_1h,
            "tx_count_24h": cnt_24h,
        }
        return {"features": features, "context": context}

    def update(
        self,
        *,
        amount: float,
        occurred_at: datetime,
        device_id: str | None,
        channel: str | None,
        location_bucket: str | None,
        counterparty: str | None,
    ) -> None:
        """Update rolling profile after scoring (skip unresolved suspicious events in production)."""
        ts = occurred_at.astimezone(timezone.utc).timestamp()
        self.amounts.append(float(amount))
        self.recent_events.append((ts, float(amount)))
        self.hours_hist[occurred_at.astimezone(timezone.utc).hour] += 1
        if device_id:
            self.seen_devices.add(str(device_id))
        if channel:
            self.seen_channels.add(str(channel))
        if counterparty:
            self.seen_beneficiaries.add(str(counterparty))
        if location_bucket and str(location_bucket).upper() not in ("NONE", "NAN", "MISSING"):
            self.last_location = str(location_bucket)
        self.last_ts = ts
        self.total_count += 1


def compute_features_batch(
    df: pd.DataFrame,
    exclude_fraud_from_baseline: bool = True,
) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Compute strictly chronological leakage-safe feature matrix for an entire dataset."""
    ordered = df.sort_values("occurred_at").reset_index(drop=True)
    states: dict[str, CustomerRollingState] = {}
    feature_rows: list[dict[str, float]] = []
    contexts: list[dict[str, Any]] = []

    for row in ordered.itertuples(index=False):
        cid = str(row.customer_id)
        if cid not in states:
            states[cid] = CustomerRollingState()
        state = states[cid]

        dev = None if pd.isna(getattr(row, "device_id", None)) else str(row.device_id)
        ch = None if pd.isna(getattr(row, "channel", None)) else str(row.channel)
        loc = None if pd.isna(getattr(row, "location_bucket", None)) else str(row.location_bucket)
        cp = None if pd.isna(getattr(row, "counterparty_ref_masked", None)) else str(row.counterparty_ref_masked)
        occ = pd.Timestamp(row.occurred_at).to_pydatetime()
        if occ.tzinfo is None:
            occ = occ.replace(tzinfo=timezone.utc)

        computed = state.compute_features(
            amount=float(row.amount),
            occurred_at=occ,
            device_id=dev,
            channel=ch,
            location_bucket=loc,
            counterparty=cp,
        )
        feature_rows.append(computed["features"])
        contexts.append(computed["context"])

        # Anti-poisoning: only update customer's normal baseline with benign transactions if known
        is_fraud = int(getattr(row, "is_fraud", 0) or 0)
        if not (exclude_fraud_from_baseline and is_fraud == 1):
            state.update(
                amount=float(row.amount),
                occurred_at=occ,
                device_id=dev,
                channel=ch,
                location_bucket=loc,
                counterparty=cp,
            )

    X = pd.DataFrame(feature_rows, columns=FEATURE_COLUMNS)
    return X, contexts


def compute_features_for_event(
    history_records: Iterable[dict[str, Any]],
    candidate: dict[str, Any],
) -> dict[str, Any]:
    """Compute features and baseline context for one live transaction from prior trusted history."""
    state = CustomerRollingState()
    cand_dt = _parse_dt(candidate["occurred_at"])

    sorted_hist = sorted(history_records, key=lambda r: _parse_dt(r["occurred_at"]))
    for h in sorted_hist:
        h_dt = _parse_dt(h["occurred_at"])
        if h_dt < cand_dt:
            state.update(
                amount=float(h["amount"]),
                occurred_at=h_dt,
                device_id=h.get("device_id"),
                channel=h.get("channel"),
                location_bucket=h.get("location_bucket"),
                counterparty=h.get("counterparty_ref_masked"),
            )

    return state.compute_features(
        amount=float(candidate["amount"]),
        occurred_at=cand_dt,
        device_id=candidate.get("device_id"),
        channel=candidate.get("channel"),
        location_bucket=candidate.get("location_bucket"),
        counterparty=candidate.get("counterparty_ref_masked"),
    )


def _parse_dt(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    dt = pd.Timestamp(val).to_pydatetime()
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
