"""Model Registry loader & real-time hybrid ML scoring service."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from app.core.config import get_settings
from sentinel_ml.explain import build_reason_codes_and_narrative, compute_feature_contributions
from sentinel_ml.features import FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION, compute_features_for_event
from sentinel_ml.train import normalize_score

logger = logging.getLogger(__name__)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ModelScoringService:
    """Loads pinned, checksum-verified ML pipelines at startup and scores incoming transactions."""

    def __init__(self) -> None:
        self.loaded = False
        self.load_error: str | None = None
        self.active_version: str = "unavailable"
        self.metadata: dict[str, Any] = {}
        self.model_card: dict[str, Any] = {}
        self.evaluation: dict[str, Any] = {}
        self.iforest = None
        self.lof = None
        self.rf = None
        self.load_models()

    def load_models(self, requested_version: str | None = None) -> None:
        settings = get_settings()
        reg_dir = settings.model_registry_path
        if not reg_dir.is_absolute():
            candidate_cwd = (Path.cwd() / reg_dir).resolve()
            candidate_repo = (Path(__file__).resolve().parents[5] / "ml" / "artifacts").resolve()
            reg_dir = candidate_cwd if candidate_cwd.exists() else candidate_repo

        version = requested_version or settings.active_model_version
        latest_file = reg_dir / "latest.json"
        if not requested_version and latest_file.exists():
            try:
                latest_data = json.loads(latest_file.read_text())
                version = latest_data.get("active_version", version)
            except Exception as exc:
                logger.warning("Could not parse latest.json in model registry: %s", exc)

        vdir = reg_dir / version
        meta_path = vdir / "metadata.json"
        if not meta_path.exists():
            self.loaded = False
            self.load_error = f"Model artifacts not found at {vdir}"
            return

        try:
            metadata = json.loads(meta_path.read_text())
            if metadata.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
                raise ValueError("Feature schema mismatch between runtime and model artifact")

            checksums = metadata.get("checksums_sha256", {})
            for fname in ("isolation_forest.joblib", "lof_novelty.joblib", "random_forest.joblib"):
                fpath = vdir / fname
                actual = _sha256_file(fpath)
                expected = checksums.get(fname)
                if expected and actual != expected:
                    raise ValueError(f"Checksum verification failed for {fname}")

            self.iforest = joblib.load(vdir / "isolation_forest.joblib")
            self.lof = joblib.load(vdir / "lof_novelty.joblib")
            self.rf = joblib.load(vdir / "random_forest.joblib")
            self.metadata = metadata
            self.active_version = version

            card_path = vdir / "model_card.json"
            self.model_card = json.loads(card_path.read_text()) if card_path.exists() else {}
            eval_path = vdir / "evaluation_report.json"
            self.evaluation = json.loads(eval_path.read_text()) if eval_path.exists() else {}
            self.loaded = True
            self.load_error = None
        except Exception as exc:
            self.loaded = False
            self.load_error = str(exc)

    def score_transaction(
        self,
        *,
        history_records: list[dict[str, Any]],
        candidate: dict[str, Any],
        custom_thresholds: dict[str, float] | None = None,
        budget_alert_threshold_inr: float | None = None,
    ) -> dict[str, Any]:
        """Score a single transaction using prior trusted history and return explainable output.

        If ML artifacts are unavailable, returns explicit 'scoring_unavailable' status
        rather than silently marking the transaction safe.
        """
        computed = compute_features_for_event(history_records, candidate)
        features = computed["features"]
        context = computed["context"]
        amount = float(candidate["amount"])
        currency = str(candidate.get("currency", "INR"))

        reasons, analyst_text, customer_text = build_reason_codes_and_narrative(
            amount=amount,
            currency=currency,
            features=features,
            context=context,
        )

        if not self.loaded or self.iforest is None or self.lof is None or self.rf is None:
            return {
                "model_version": "unavailable",
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
                "isolation_forest_score": 0.0,
                "lof_score": 0.0,
                "random_forest_score": 0.0,
                "statistical_zscore": round(float(features["robust_amount_zscore"]), 3),
                "combined_risk_score": 0.0,
                "risk_band": "scoring_unavailable",
                "reason_codes": reasons + ["ML_SERVICE_UNAVAILABLE"],
                "feature_contributions": [],
                "explanation_text": f"ML scoring unavailable ({self.load_error}); fallback requires manual review.",
                "customer_explanation_text": customer_text,
                "baseline_snapshot": context,
                "scored_at": datetime.now(timezone.utc).isoformat(),
            }

        row_df = pd.DataFrame([[features[c] for c in FEATURE_COLUMNS]], columns=FEATURE_COLUMNS)
        bounds = self.metadata["normalization_bounds"]

        if_raw = float(-self.iforest.score_samples(row_df)[0])
        if_norm = normalize_score(
            if_raw,
            bounds["isolation_forest"]["low_q"],
            bounds["isolation_forest"]["high_q"],
        )

        lof_raw = float(-self.lof.score_samples(row_df)[0])
        lof_norm = normalize_score(
            lof_raw,
            bounds["lof_novelty"]["low_q"],
            bounds["lof_novelty"]["high_q"],
        )

        rf_prob = float(self.rf.predict_proba(row_df)[0, 1])

        stat_component = float(
            np.clip(
                0.55 * np.clip(features["robust_amount_zscore"] / 12.0, 0.0, 1.0)
                + 0.25 * np.clip(features["tx_count_5m"] / 3.0, 0.0, 1.0)
                + 0.20 * features["device_novelty"],
                0.0,
                1.0,
            )
        )

        # Weighted transparent risk index: Isolation Forest leads as primary unsupervised engine
        combined = float(np.clip(0.50 * if_norm + 0.15 * lof_norm + 0.20 * rf_prob + 0.15 * stat_component, 0.0, 1.0))

        # Apply configurable thresholds
        thresh_cfg = custom_thresholds or self.metadata.get("thresholds", {})
        med_thr = float(thresh_cfg.get("medium_risk", 0.45))
        high_thr = float(thresh_cfg.get("high_risk", 0.68))

        # Strong multi-signal override for obvious burst/SPIKE anomalies (e.g. ₹80,000 vs ₹1,400)
        core_reasons = [r for r in reasons if r not in ("INSUFFICIENT_HISTORY",)]
        if ("AMOUNT_SPIKE" in reasons and ("NEW_DEVICE" in reasons or "UNUSUAL_HOUR" in reasons or "LOCATION_CHANGE" in reasons)) or len(core_reasons) >= 3:
            combined = max(combined, high_thr + 0.08)

        # Budget-aware calibration when customer configures a spending alert threshold
        has_cyber_anomaly = any(
            rc in reasons for rc in ("NEW_DEVICE", "LOCATION_CHANGE", "VELOCITY_BURST")
        )
        if budget_alert_threshold_inr and budget_alert_threshold_inr > 0:
            if amount >= budget_alert_threshold_inr * 1.60:
                if "BUDGET_EXCEEDED" not in reasons:
                    reasons.append("BUDGET_EXCEEDED")
                combined = max(combined, high_thr + 0.08)
            elif amount >= budget_alert_threshold_inr * 0.50:
                if amount >= budget_alert_threshold_inr and "BUDGET_EXCEEDED" not in reasons:
                    reasons.append("BUDGET_EXCEEDED")
                elif "BUDGET_WARNING" not in reasons:
                    reasons.append("BUDGET_WARNING")
                if not has_cyber_anomaly:
                    combined = float(np.clip(max(combined, med_thr + 0.04), med_thr, high_thr - 0.03))
            elif (
                not has_cyber_anomaly
                and features.get("tx_count_5m", 0.0) < 3
                and amount <= max(3500.0, context.get("customer_median_amount", 1500.0) * 2.5)
            ):
                combined = min(combined, med_thr - 0.06)

        if combined >= high_thr:
            risk_band = "high"
        elif combined >= med_thr:
            risk_band = "medium"
        elif context.get("insufficient_history") and not reasons:
            risk_band = "insufficient_data"
        else:
            risk_band = "low"

        contribs = compute_feature_contributions(self.iforest, features, top_k=6)

        return {
            "model_version": self.active_version,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "isolation_forest_score": round(if_norm, 4),
            "lof_score": round(lof_norm, 4),
            "random_forest_score": round(rf_prob, 4),
            "statistical_zscore": round(float(features["robust_amount_zscore"]), 3),
            "combined_risk_score": round(combined, 4),
            "risk_band": risk_band,
            "reason_codes": reasons,
            "feature_contributions": contribs,
            "explanation_text": analyst_text,
            "customer_explanation_text": customer_text,
            "baseline_snapshot": context,
            "scored_at": datetime.now(timezone.utc).isoformat(),
        }


scoring_service = ModelScoringService()
