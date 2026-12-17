"""Dataset verification and quality reporting prior to ML training."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import pandas as pd


@dataclass
class DatasetVerificationReport:
    dataset_source: str
    row_count: int
    meets_minimum_20k: bool
    duplicate_event_ids: int
    missing_rates: dict[str, float]
    invalid_amount_count: int
    null_timestamp_count: int
    is_chronological_sortable: bool
    currencies: list[str]
    fraud_label_count: int
    fraud_prevalence_rate: float
    date_range_start: str
    date_range_end: str
    warnings: list[str]
    passed: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_transaction_dataset(
    df: pd.DataFrame,
    min_rows: int = 20_000,
    allow_small_for_test: bool = False,
) -> tuple[pd.DataFrame, DatasetVerificationReport]:
    """Validate provenance, deduplicate event IDs, check bounds, and return clean DataFrame + report."""
    warnings: list[str] = []
    work = df.copy()

    row_count = int(len(work))
    meets_min = row_count >= min_rows
    if not meets_min:
        warnings.append(f"Row count ({row_count}) is below recommended {min_rows} threshold.")

    dup_count = int(work.duplicated(subset=["source_event_id"]).sum()) if "source_event_id" in work else 0
    if dup_count > 0:
        warnings.append(f"Removed {dup_count} duplicate source_event_id rows.")
        work = work.drop_duplicates(subset=["source_event_id"], keep="first").reset_index(drop=True)

    work["occurred_at"] = pd.to_datetime(work["occurred_at"], utc=True, errors="coerce")
    null_ts = int(work["occurred_at"].isna().sum())
    if null_ts > 0:
        warnings.append(f"Dropped {null_ts} rows with invalid/null timestamps.")
        work = work.dropna(subset=["occurred_at"]).reset_index(drop=True)

    work["amount"] = pd.to_numeric(work["amount"], errors="coerce")
    invalid_amt = int((work["amount"].isna() | (work["amount"] <= 0)).sum())
    if invalid_amt > 0:
        warnings.append(f"Dropped {invalid_amt} rows with missing or non-positive amounts.")
        work = work[work["amount"].notna() & (work["amount"] > 0)].reset_index(drop=True)

    work = work.sort_values("occurred_at").reset_index(drop=True)

    missing_rates = {col: round(float(work[col].isna().mean()), 6) for col in work.columns}
    currencies = sorted(work["currency"].dropna().astype(str).unique().tolist()) if "currency" in work else []

    if "is_fraud" in work:
        fraud_count = int(work["is_fraud"].fillna(0).astype(int).sum())
        fraud_rate = round(float(fraud_count / max(len(work), 1)), 6)
    else:
        fraud_count = 0
        fraud_rate = 0.0
        warnings.append("Dataset lacks is_fraud label column; supervised comparison disabled.")

    source = str(work["dataset_source"].iloc[0]) if "dataset_source" in work and len(work) else "unknown"
    start_str = work["occurred_at"].min().isoformat() if len(work) else ""
    end_str = work["occurred_at"].max().isoformat() if len(work) else ""

    passed = (
        (meets_min or allow_small_for_test)
        and len(work) > 0
        and int(work["occurred_at"].isna().sum()) == 0
        and int((work["amount"] <= 0).sum()) == 0
    )

    report = DatasetVerificationReport(
        dataset_source=source,
        row_count=int(len(work)),
        meets_minimum_20k=meets_min,
        duplicate_event_ids=dup_count,
        missing_rates=missing_rates,
        invalid_amount_count=invalid_amt,
        null_timestamp_count=null_ts,
        is_chronological_sortable=True,
        currencies=currencies,
        fraud_label_count=fraud_count,
        fraud_prevalence_rate=fraud_rate,
        date_range_start=start_str,
        date_range_end=end_str,
        warnings=warnings,
        passed=passed,
    )
    return work, report
