"""Synthetic multi-scenario banking datasets & external CSV adapters.

ACADEMIC PROTOTYPE NOTICE:
All synthetic records generated here are fictional, non-identifying, and intended
exclusively for anomaly-detection research and educational demonstration.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import numpy as np
import pandas as pd

CHANNELS = ["UPI", "MOBILE_APP", "WEB_BANKING", "IMPS", "NEFT", "CARD_ECOM"]
CATEGORIES = ["groceries", "utilities", "salary_credit", "peer_transfer", "retail", "travel", "bill_pay"]
REGIONS = {
    "IN-MH": (19.0760, 72.8777),
    "IN-KA": (12.9716, 77.5946),
    "IN-DL": (28.6139, 77.2090),
    "IN-TN": (13.0827, 80.2707),
    "IN-TG": (17.3850, 78.4867),
    "IN-WB": (22.5726, 88.3639),
    "SIM-FOREIGN-EU": (50.1109, 8.6821),
    "SIM-FOREIGN-US": (40.7128, -74.0060),
}
DOMESTIC_REGIONS = ["IN-MH", "IN-KA", "IN-DL", "IN-TN", "IN-TG", "IN-WB"]

SCENARIO_TYPES = [
    "normal",
    "amount_spike",
    "velocity_burst",
    "unusual_hour_new_device",
    "impossible_travel",
    "account_takeover_chain",
    "phishing_lure_transfer",
]


@dataclass(frozen=True)
class CustomerArchetype:
    name: str
    median_amount_inr: float
    sigma: float
    peak_hours: tuple[int, ...]
    daily_rate: float


ARCHETYPES = [
    CustomerArchetype("salaried", 1800.0, 0.55, (9, 10, 13, 18, 19, 20, 21), 1.6),
    CustomerArchetype("student", 650.0, 0.60, (11, 14, 17, 20, 22, 23), 1.9),
    CustomerArchetype("sme_owner", 14500.0, 0.70, (10, 11, 12, 15, 16, 17, 18), 2.8),
    CustomerArchetype("retiree", 1400.0, 0.45, (8, 9, 10, 11, 16, 17), 0.9),
    CustomerArchetype("frequent_traveler", 4200.0, 0.65, (7, 9, 13, 18, 21, 22), 2.1),
]


def generate_synthetic_banking_dataset(
    n_rows: int = 50_000,
    n_customers: int = 450,
    anomaly_rate: float = 0.025,
    seed: int = 42,
    start_time: datetime | None = None,
) -> pd.DataFrame:
    """Generate a chronological synthetic online banking dataset with customer histories.

    Includes normal customer-specific behaviour plus 6 labeled attack/anomaly scenarios.
    """
    rng = np.random.default_rng(seed)
    base_dt = start_time or datetime(2026, 9, 1, 6, 0, 0, tzinfo=timezone.utc)

    # Create synthetic customer cohorts
    customers = []
    for idx in range(n_customers):
        arch = ARCHETYPES[int(rng.integers(0, len(ARCHETYPES)))]
        home_region = DOMESTIC_REGIONS[int(rng.integers(0, len(DOMESTIC_REGIONS)))]
        primary_device = f"dev-{idx:04d}-a"
        secondary_device = f"dev-{idx:04d}-b"
        pref_channels = list(
            rng.choice(["UPI", "MOBILE_APP", "WEB_BANKING", "IMPS", "CARD_ECOM"], size=3, replace=False)
        )
        known_beneficiaries = [f"BEN-{idx:04d}-{b:02d}" for b in range(1, 7)]
        customers.append(
            {
                "customer_id": f"CUST-{idx + 1:04d}",
                "account_id": f"ACC-{idx + 1:04d}",
                "archetype": arch,
                "home_region": home_region,
                "devices": [primary_device, secondary_device],
                "pref_channels": pref_channels,
                "beneficiaries": known_beneficiaries,
                "base_median": float(arch.median_amount_inr * rng.uniform(0.75, 1.35)),
            }
        )

    rows: list[dict] = []
    # Spread transactions chronologically over ~90 days
    horizon_seconds = 90 * 24 * 3600
    n_anomalies_target = max(1, int(n_rows * anomaly_rate))
    n_normal = n_rows - n_anomalies_target

    # Generate normal transactions distributed across customers
    weights = np.array([c["archetype"].daily_rate for c in customers], dtype=float)
    weights /= weights.sum()
    cust_assignments = rng.choice(n_customers, size=n_normal, p=weights)

    day_offsets = rng.uniform(0, horizon_seconds, size=n_normal)
    for i in range(n_normal):
        c = customers[int(cust_assignments[i])]
        arch = c["archetype"]
        # Pick timestamp with realistic active-hour preference
        dt_base = base_dt + timedelta(seconds=float(day_offsets[i]))
        hour = int(rng.choice(arch.peak_hours))
        minute = int(rng.integers(0, 60))
        second = int(rng.integers(0, 60))
        occurred_at = dt_base.replace(hour=hour, minute=minute, second=second)

        amount = float(np.round(np.exp(np.log(c["base_median"]) + rng.normal(0.0, arch.sigma)), 2))
        amount = float(np.clip(amount, 50.0, 250_000.0))

        # Frequent traveler occasionally visits other domestic regions
        if arch.name == "frequent_traveler" and rng.random() < 0.18:
            region = DOMESTIC_REGIONS[int(rng.integers(0, len(DOMESTIC_REGIONS)))]
        else:
            region = c["home_region"]

        device = c["devices"][0] if rng.random() < 0.84 else c["devices"][1]
        channel = c["pref_channels"][0] if rng.random() < 0.72 else str(rng.choice(c["pref_channels"]))
        beneficiary = str(rng.choice(c["beneficiaries"]))
        category = str(rng.choice(["groceries", "utilities", "peer_transfer", "retail", "bill_pay"]))

        rows.append(
            {
                "source_event_id": f"SYN-N-{i:07d}",
                "customer_id": c["customer_id"],
                "account_id": c["account_id"],
                "amount": amount,
                "currency": "INR",
                "transaction_type": "debit",
                "channel": channel,
                "category": category,
                "counterparty_ref_masked": beneficiary,
                "location_bucket": region,
                "device_id": device,
                "source_ip_demo": f"198.51.100.{int(rng.integers(10, 200))}",
                "occurred_at": occurred_at,
                "is_fraud": 0,
                "scenario_type": "normal",
                "dataset_source": "sentinel_synthetic_v1",
                "is_simulation": True,
            }
        )

    # Generate labeled anomalous / simulated cyberattack scenarios in the later 80% of the window
    # (ensuring customer histories exist before anomalies occur)
    anomaly_scenarios = [
        "amount_spike",
        "velocity_burst",
        "unusual_hour_new_device",
        "impossible_travel",
        "account_takeover_chain",
        "phishing_lure_transfer",
    ]
    idx_counter = 0
    while idx_counter < n_anomalies_target:
        c = customers[int(rng.integers(0, n_customers))]
        scenario = anomaly_scenarios[idx_counter % len(anomaly_scenarios)]
        dt_offset = float(rng.uniform(0.15 * horizon_seconds, horizon_seconds - 3600))
        occurred_at = base_dt + timedelta(seconds=dt_offset)

        if scenario == "velocity_burst":
            burst_count = min(4, n_anomalies_target - idx_counter)
            for b in range(burst_count):
                b_time = occurred_at + timedelta(seconds=int(b * rng.integers(35, 95)))
                rows.append(
                    {
                        "source_event_id": f"SYN-A-{idx_counter:07d}",
                        "customer_id": c["customer_id"],
                        "account_id": c["account_id"],
                        "amount": float(np.round(c["base_median"] * rng.uniform(3.2, 8.5), 2)),
                        "currency": "INR",
                        "transaction_type": "debit",
                        "channel": "IMPS",
                        "category": "peer_transfer",
                        "counterparty_ref_masked": f"NEW-BEN-{idx_counter:05d}",
                        "location_bucket": c["home_region"],
                        "device_id": f"unknown-dev-{idx_counter}",
                        "source_ip_demo": f"203.0.113.{int(rng.integers(10, 240))}",
                        "occurred_at": b_time,
                        "is_fraud": 1,
                        "scenario_type": "velocity_burst",
                        "dataset_source": "sentinel_synthetic_v1",
                        "is_simulation": True,
                    }
                )
                idx_counter += 1
            continue

        if scenario == "amount_spike":
            amount = float(np.round(max(45_000.0, c["base_median"] * rng.uniform(18.0, 55.0)), 2))
            hour = int(rng.choice([1, 2, 3, 23, 14]))
            occurred_at = occurred_at.replace(hour=hour, minute=int(rng.integers(0, 60)))
            region = c["home_region"]
            device = c["devices"][0] if rng.random() < 0.4 else f"rogue-dev-{idx_counter}"
            channel = "NEFT"
        elif scenario == "unusual_hour_new_device":
            amount = float(np.round(c["base_median"] * rng.uniform(8.0, 25.0), 2))
            occurred_at = occurred_at.replace(hour=int(rng.choice([1, 2, 3, 4])), minute=int(rng.integers(0, 60)))
            region = c["home_region"]
            device = f"new-emulated-dev-{idx_counter}"
            channel = "WEB_BANKING"
        elif scenario == "impossible_travel":
            amount = float(np.round(c["base_median"] * rng.uniform(6.0, 20.0), 2))
            occurred_at = occurred_at.replace(hour=int(rng.integers(0, 24)), minute=int(rng.integers(0, 60)))
            region = str(rng.choice(["SIM-FOREIGN-EU", "SIM-FOREIGN-US"]))
            device = f"vpn-exit-dev-{idx_counter}"
            channel = "CARD_ECOM"
        elif scenario == "account_takeover_chain":
            amount = float(np.round(max(65_000.0, c["base_median"] * rng.uniform(22.0, 60.0)), 2))
            occurred_at = occurred_at.replace(hour=int(rng.choice([2, 3, 4])), minute=int(rng.integers(0, 60)))
            region = str(rng.choice(["SIM-FOREIGN-EU", "IN-DL" if c["home_region"] != "IN-DL" else "IN-MH"]))
            device = f"ato-hijack-dev-{idx_counter}"
            channel = "IMPS"
        else:  # phishing_lure_transfer
            amount = float(np.round(c["base_median"] * rng.uniform(10.0, 32.0), 2))
            occurred_at = occurred_at.replace(hour=int(rng.integers(0, 24)), minute=int(rng.integers(0, 60)))
            region = c["home_region"]
            device = f"phish-browser-{idx_counter}"
            channel = "WEB_BANKING"

        rows.append(
            {
                "source_event_id": f"SYN-A-{idx_counter:07d}",
                "customer_id": c["customer_id"],
                "account_id": c["account_id"],
                "amount": float(np.clip(amount, 500.0, 950_000.0)),
                "currency": "INR",
                "transaction_type": "debit",
                "channel": channel,
                "category": "peer_transfer",
                "counterparty_ref_masked": f"NEW-BEN-{idx_counter:05d}",
                "location_bucket": region,
                "device_id": device,
                "source_ip_demo": f"203.0.113.{int(rng.integers(10, 240))}",
                "occurred_at": occurred_at,
                "is_fraud": 1,
                "scenario_type": scenario,
                "dataset_source": "sentinel_synthetic_v1",
                "is_simulation": True,
            }
        )
        idx_counter += 1

    df = pd.DataFrame(rows)
    df["occurred_at"] = pd.to_datetime(df["occurred_at"], utc=True)
    df = df.sort_values(["occurred_at", "source_event_id"]).reset_index(drop=True)
    return df


def generate_foren_pptx_walkthrough() -> pd.DataFrame:
    """Return the exact illustrative 5-transaction scenario from FOREN.pptx:
    ₹1,000, ₹1,500, ₹2,000, ₹1,200 followed by an anomalous ₹80,000 transaction.
    """
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    amounts = [1000.0, 1500.0, 2000.0, 1200.0, 80000.0]
    channels = ["UPI", "UPI", "MOBILE_APP", "UPI", "NEFT"]
    hours = [10, 14, 18, 11, 2]
    offsets_days = [0, 2, 4, 6, 7]

    records = []
    for idx, (amt, ch, hr, d_off) in enumerate(zip(amounts, channels, hours, offsets_days, strict=True)):
        ts = (base + timedelta(days=d_off)).replace(hour=hr, minute=15)
        is_unusual = idx == 4
        records.append(
            {
                "source_event_id": f"FOREN-PPTX-{idx + 1:03d}",
                "customer_id": "CUST-FOREN-DEMO",
                "account_id": "ACC-FOREN-DEMO",
                "amount": amt,
                "currency": "INR",
                "transaction_type": "debit",
                "channel": ch,
                "category": "peer_transfer" if is_unusual else "groceries",
                "counterparty_ref_masked": "EXT-MULE-9910" if is_unusual else f"LOCAL-MERCHANT-{idx + 1}",
                "location_bucket": "SIM-FOREIGN-EU" if is_unusual else "IN-MH",
                "device_id": "dev-foren-unknown-99" if is_unusual else "dev-foren-primary",
                "source_ip_demo": "203.0.113.88" if is_unusual else "198.51.100.24",
                "occurred_at": ts,
                "is_fraud": 1 if is_unusual else 0,
                "scenario_type": "amount_spike" if is_unusual else "normal",
                "dataset_source": "foren_pptx_walkthrough",
                "is_simulation": True,
            }
        )
    return pd.DataFrame(records)


def load_harmonized_external_csv(
    csv_path: str | Path,
    dataset_kind: Literal["ulb", "paysim", "banksim", "ieee_cis"],
    max_rows: int | None = None,
) -> pd.DataFrame:
    """Adapt external research datasets into the SENTINEL harmonized schema without fabricating missing fields.

    Explicitly excludes PaySim balance-leakage columns (`oldbalanceOrg`, `newbalanceOrig`,
    `oldbalanceDest`, `newbalanceDest`) and retains `dataset_source` provenance.
    """
    path = Path(csv_path)
    df = pd.read_csv(path, nrows=max_rows)
    base_dt = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    if dataset_kind == "ulb":
        # ULB exposes Time (seconds from first tx), Amount, Class (no customer ID!)
        out = pd.DataFrame(
            {
                "source_event_id": [f"ULB-{i}" for i in range(len(df))],
                "customer_id": "ULB-ANONYMIZED-GLOBAL",
                "account_id": "ULB-ANONYMIZED-GLOBAL",
                "amount": df["Amount"].astype(float).clip(lower=0.01),
                "currency": "EUR",
                "transaction_type": "card_tx",
                "channel": "CARD_ECOM",
                "category": "unknown",
                "counterparty_ref_masked": "ANONYMIZED",
                "location_bucket": pd.Series([None] * len(df), dtype="object"),
                "device_id": pd.Series([None] * len(df), dtype="object"),
                "occurred_at": pd.to_datetime(df["Time"], unit="s", origin=base_dt, utc=True),
                "is_fraud": df["Class"].astype(int),
                "scenario_type": np.where(df["Class"] == 1, "external_labeled_fraud", "normal"),
                "dataset_source": "kaggle_ulb_creditcard",
                "is_simulation": False,
            }
        )
        return out

    if dataset_kind == "paysim":
        # Exclude oldbalanceOrg/newbalanceOrig/oldbalanceDest/newbalanceDest due to known leakage!
        out = pd.DataFrame(
            {
                "source_event_id": [f"PAYSIM-{i}" for i in range(len(df))],
                "customer_id": df["nameOrig"].astype(str),
                "account_id": df["nameOrig"].astype(str),
                "amount": df["amount"].astype(float).clip(lower=0.01),
                "currency": "USD",
                "transaction_type": df["type"].astype(str),
                "channel": df["type"].astype(str),
                "category": "transfer",
                "counterparty_ref_masked": df["nameDest"].astype(str).str[:6] + "***",
                "location_bucket": pd.Series([None] * len(df), dtype="object"),
                "device_id": pd.Series([None] * len(df), dtype="object"),
                "occurred_at": pd.to_datetime(df["step"], unit="h", origin=base_dt, utc=True),
                "is_fraud": df["isFraud"].astype(int),
                "scenario_type": np.where(df["isFraud"] == 1, "external_labeled_fraud", "normal"),
                "dataset_source": "kaggle_paysim_synthetic",
                "is_simulation": True,
            }
        )
        return out

    if dataset_kind == "banksim":
        out = pd.DataFrame(
            {
                "source_event_id": [f"BANKSIM-{i}" for i in range(len(df))],
                "customer_id": df["customer"].astype(str).str.strip("'\""),
                "account_id": df["customer"].astype(str).str.strip("'\""),
                "amount": df["amount"].astype(float).clip(lower=0.01),
                "currency": "EUR",
                "transaction_type": "debit",
                "channel": "BANK_PORTAL",
                "category": df["category"].astype(str).str.strip("'\""),
                "counterparty_ref_masked": df["merchant"].astype(str).str.strip("'\""),
                "location_bucket": df["zipcodeOri"].astype(str).str.strip("'\""),
                "device_id": pd.Series([None] * len(df), dtype="object"),
                "occurred_at": pd.to_datetime(df["step"], unit="D", origin=base_dt, utc=True),
                "is_fraud": df["fraud"].astype(int),
                "scenario_type": np.where(df["fraud"] == 1, "external_labeled_fraud", "normal"),
                "dataset_source": "kaggle_banksim_synthetic",
                "is_simulation": True,
            }
        )
        return out

    # ieee_cis
    out = pd.DataFrame(
        {
            "source_event_id": df["TransactionID"].astype(str),
            "customer_id": df["card1"].fillna(-1).astype(str),
            "account_id": df["card1"].fillna(-1).astype(str),
            "amount": df["TransactionAmt"].astype(float).clip(lower=0.01),
            "currency": "USD",
            "transaction_type": df["ProductCD"].astype(str),
            "channel": df["DeviceType"].fillna("UNKNOWN").astype(str),
            "category": df["ProductCD"].astype(str),
            "counterparty_ref_masked": df["P_emaildomain"].fillna("UNKNOWN").astype(str),
            "location_bucket": df["addr1"].fillna("MISSING").astype(str),
            "device_id": df["DeviceInfo"].astype("object"),
            "occurred_at": pd.to_datetime(df["TransactionDT"], unit="s", origin=base_dt, utc=True),
            "is_fraud": df["isFraud"].astype(int),
            "scenario_type": np.where(df["isFraud"] == 1, "external_labeled_fraud", "normal"),
            "dataset_source": "kaggle_ieee_cis",
            "is_simulation": False,
        }
    )
    return out
