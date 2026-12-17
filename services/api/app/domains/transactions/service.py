"""Shared transactional ingestion, ML scoring, alert creation, and real-time event emission."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import sha256_hex
from app.db.audit import record_audit_event
from app.db.models import (
    Account,
    Alert,
    AnomalyScore,
    Customer,
    CustomerProfile,
    ForensicIncident,
    InAppNotification,
    SystemSetting,
    Transaction,
    User,
    next_ref_code,
)
from app.domains.detection.scoring import scoring_service
from app.domains.ws.bus import event_bus


def _get_emergency_controls(db: Session) -> dict[str, bool]:
    row = db.get(SystemSetting, "emergency_controls")
    return row.value_json if row else {"demo_ingestion_paused": False, "alert_fanout_paused": False, "read_only_mode": False}


def _get_escalation_thresholds(db: Session) -> dict[str, Any]:
    row = db.get(SystemSetting, "escalation_policy")
    return row.value_json if row else {"medium_threshold": 0.45, "high_threshold": 0.68, "auto_escalate_high": True}


async def ingest_and_score_transaction(
    db: Session,
    *,
    account: Account,
    customer: Customer,
    amount_minor: int,
    currency: str,
    transaction_type: str,
    channel: str,
    category: str,
    counterparty_ref_masked: str,
    occurred_at: datetime | None,
    location_bucket: str | None,
    device_id: str | None,
    source_ip_demo: str | None,
    source_event_id: str,
    actor_id: str,
    actor_role: str,
    request_id: str,
    is_simulation: bool = True,
    force_incident_type: str | None = None,
    simulation_scenario_id: str | None = None,
) -> dict[str, Any]:
    """Idempotently ingest a transaction, score via Isolation Forest/LOF/RF/MAD, create alert/incident, and publish WebSockets."""
    controls = _get_emergency_controls(db)
    if controls.get("read_only_mode"):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Platform is in read-only maintenance mode")
    if controls.get("demo_ingestion_paused") and is_simulation:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Demo transaction ingestion is paused by administrator")

    explicit_occ = (occurred_at if occurred_at.tzinfo else occurred_at.replace(tzinfo=timezone.utc)) if occurred_at else None
    occ_utc = explicit_occ or datetime.now(timezone.utc)
    canonical_payload = {
        "account_id": account.account_id,
        "amount_minor": amount_minor,
        "currency": currency.upper(),
        "transaction_type": transaction_type,
        "channel": channel.upper(),
        "counterparty_ref_masked": counterparty_ref_masked,
        "occurred_at": explicit_occ.isoformat() if explicit_occ else None,
        "location_bucket": location_bucket,
        "device_id": device_id,
    }
    payload_hash = sha256_hex(json.dumps(canonical_payload, sort_keys=True))

    # Idempotency check
    existing = db.execute(select(Transaction).where(Transaction.source_event_id == source_event_id)).scalar_one_or_none()
    if existing:
        if existing.idempotency_payload_hash != payload_hash:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Idempotency key conflict: source_event_id already used with a different payload",
            )
        existing_score = db.execute(
            select(AnomalyScore).where(AnomalyScore.transaction_id == existing.transaction_id).order_by(desc(AnomalyScore.scored_at)).limit(1)
        ).scalar_one_or_none()
        return {
            "idempotent_replay": True,
            "transaction_id": existing.transaction_id,
            "source_event_id": existing.source_event_id,
            "status": existing.status,
            "risk_band": existing_score.risk_band if existing_score else "unknown",
            "combined_risk_score": existing_score.combined_risk_score if existing_score else 0.0,
        }

    # Fetch strictly prior trusted transactions (exclude declined/under_review to prevent baseline poisoning)
    prior_rows = (
        db.execute(
            select(Transaction)
            .where(
                Transaction.customer_id == customer.customer_id,
                Transaction.occurred_at < occ_utc,
                Transaction.status.in_(["completed", "confirmed_by_customer"]),
            )
            .order_by(Transaction.occurred_at.asc())
        )
        .scalars()
        .all()
    )

    history_records = [
        {
            "amount": r.amount_minor / 100.0,
            "currency": r.currency,
            "channel": r.channel,
            "counterparty_ref_masked": r.counterparty_ref_masked,
            "occurred_at": r.occurred_at,
            "location_bucket": r.location_bucket,
            "device_id": r.device_id,
        }
        for r in prior_rows
    ]

    candidate = {
        "amount": amount_minor / 100.0,
        "currency": currency.upper(),
        "channel": channel.upper(),
        "counterparty_ref_masked": counterparty_ref_masked,
        "occurred_at": occ_utc,
        "location_bucket": location_bucket,
        "device_id": device_id,
    }

    esc_policy = _get_escalation_thresholds(db)
    score_res = scoring_service.score_transaction(
        history_records=history_records,
        candidate=candidate,
        custom_thresholds={
            "medium_risk": float(esc_policy.get("medium_threshold", 0.45)),
            "high_risk": float(esc_policy.get("high_threshold", 0.68)),
        },
        budget_alert_threshold_inr=round(customer.tx_alert_threshold_minor / 100.0, 2),
    )

    tx_status = "under_review" if score_res["risk_band"] == "high" else "completed"
    tx = Transaction(
        account_id=account.account_id,
        customer_id=customer.customer_id,
        amount_minor=amount_minor,
        currency=currency.upper(),
        transaction_type=transaction_type,
        channel=channel.upper(),
        category=category,
        counterparty_ref_masked=counterparty_ref_masked,
        occurred_at=occ_utc,
        received_at=datetime.now(timezone.utc),
        location_bucket=location_bucket,
        device_id=device_id,
        source_ip_demo=source_ip_demo or "198.51.100.25",
        status=tx_status,
        source_event_id=source_event_id,
        idempotency_payload_hash=payload_hash,
        raw_event_json={**canonical_payload, "source_event_id": source_event_id, "is_simulation": is_simulation},
        is_simulation=is_simulation,
    )
    db.add(tx)
    db.flush()

    score_row = AnomalyScore(
        transaction_id=tx.transaction_id,
        model_version=score_res["model_version"],
        feature_schema_version=score_res["feature_schema_version"],
        isolation_forest_score=score_res["isolation_forest_score"],
        lof_score=score_res["lof_score"],
        random_forest_score=score_res["random_forest_score"],
        statistical_zscore=score_res["statistical_zscore"],
        combined_risk_score=score_res["combined_risk_score"],
        risk_band=score_res["risk_band"],
        reason_codes_json=score_res["reason_codes"],
        feature_contributions_json=score_res["feature_contributions"],
        explanation_text=score_res["explanation_text"],
        customer_explanation_text=score_res["customer_explanation_text"],
        baseline_snapshot_json=score_res["baseline_snapshot"],
    )
    db.add(score_row)
    db.flush()

    # Update customer profile only for low-risk transactions
    if score_res["risk_band"] in ("low", "insufficient_data"):
        prof = db.execute(select(CustomerProfile).where(CustomerProfile.customer_id == customer.customer_id)).scalar_one_or_none()
        if prof:
            snap = score_res["baseline_snapshot"]
            prof.observation_count = int(snap.get("prior_tx_count", prof.observation_count)) + 1
            prof.median_amount_minor = int(round(float(snap.get("customer_median_amount", 1500.0)) * 100))
            prof.last_location = location_bucket or prof.last_location
            prof.quality_flag = "ok" if prof.observation_count >= 5 else "insufficient_history"
            prof.updated_at = datetime.now(timezone.utc)

    alert_row = None
    incident_row = None
    fanout_paused = bool(controls.get("alert_fanout_paused"))

    if score_res["risk_band"] in ("medium", "high") and not fanout_paused:
        analyst = db.execute(select(User).where(User.primary_role == "analyst", User.is_active.is_(True)).limit(1)).scalar_one_or_none()
        alert_row = Alert(
            transaction_id=tx.transaction_id,
            customer_id=customer.customer_id,
            score_id=score_row.score_id,
            risk_band=score_res["risk_band"],
            status="open",
            source="threat_sim" if simulation_scenario_id else "ml_engine",
            assigned_analyst_id=analyst.user_id if (analyst and score_res["risk_band"] == "high") else None,
            escalated_to_role="forensics" if (score_res["risk_band"] == "high" and esc_policy.get("auto_escalate_high")) else None,
        )
        db.add(alert_row)
        db.flush()

        # Notify customer safely if they have a portal login
        if customer.user_id:
            db.add(
                InAppNotification(
                    user_id=customer.user_id,
                    title="Unusual Activity Check" if score_res["risk_band"] == "high" else "Spending Pattern Notice",
                    message=score_res["customer_explanation_text"],
                    severity="warning" if score_res["risk_band"] == "high" else "info",
                    deep_link="/customer",
                    event_key=f"tx-alert-{tx.transaction_id}",
                )
            )

        # Create Cyber Forensics incident for high-risk or explicit simulation scenarios
        if score_res["risk_band"] == "high" or force_incident_type:
            inc_type = force_incident_type or (
                "impossible_travel"
                if "LOCATION_CHANGE" in score_res["reason_codes"]
                else "account_takeover"
                if "NEW_DEVICE" in score_res["reason_codes"]
                else "unauthorized_transfer"
            )
            incident_row = ForensicIncident(
                incident_ref=next_ref_code(db, ForensicIncident.incident_ref, "INC-2026-"),
                title=f"Simulated {inc_type.replace('_', ' ').title()} Signal ({tx.source_event_id})",
                severity="critical" if score_res["combined_risk_score"] >= 0.85 else "high",
                incident_type=inc_type,
                status="detected",
                customer_id=customer.customer_id,
                related_transaction_id=tx.transaction_id,
                source_ip_demo=tx.source_ip_demo or "203.0.113.50",
                device_ref=tx.device_id or "unknown-device",
                geo_origin=customer.home_region,
                geo_target=tx.location_bucket or customer.home_region,
                mitre_tactic="TA0040 / T1657 - Financial Theft (Sim)",
                is_simulation=is_simulation,
                simulation_scenario_id=simulation_scenario_id,
                timeline_json=[
                    {
                        "ts": occ_utc.isoformat(),
                        "source": "ml_engine",
                        "event": f"Transaction {tx.source_event_id} scored {score_res['combined_risk_score']} ({score_res['risk_band']})",
                    }
                ],
            )
            db.add(incident_row)
            db.flush()

    record_audit_event(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        action="transaction.ingested",
        resource_type="transaction",
        resource_id=tx.transaction_id,
        outcome="success",
        request_id=request_id,
        metadata={
            "source_event_id": source_event_id,
            "risk_band": score_res["risk_band"],
            "combined_score": score_res["combined_risk_score"],
            "alert_created": bool(alert_row),
        },
    )
    db.commit()

    # Publish role-scoped WebSocket updates
    tx_event_payload = {
        "transaction_id": tx.transaction_id,
        "source_event_id": tx.source_event_id,
        "customer_id": customer.customer_id,
        "customer_code": customer.customer_code,
        "amount_inr": round(amount_minor / 100.0, 2),
        "currency": tx.currency,
        "channel": tx.channel,
        "status": tx.status,
        "risk_band": score_res["risk_band"],
        "combined_risk_score": score_res["combined_risk_score"],
        "reason_codes": score_res["reason_codes"],
        "occurred_at": occ_utc.isoformat(),
        "location_bucket": tx.location_bucket,
    }
    await event_bus.publish(
        channel="admin.metrics",
        event_type="transaction.scored",
        target_roles=["admin"],
        payload=tx_event_payload,
        is_simulation=is_simulation,
    )
    if alert_row:
        await event_bus.publish(
            channel="analyst.alerts",
            event_type="alert.created",
            target_roles=["analyst", "admin"],
            payload={**tx_event_payload, "alert_id": alert_row.alert_id},
            is_simulation=is_simulation,
        )
    if incident_row:
        await event_bus.publish(
            channel="forensics.incidents",
            event_type="incident.detected",
            target_roles=["forensics", "admin"],
            payload={
                **tx_event_payload,
                "incident_id": incident_row.incident_id,
                "incident_ref": incident_row.incident_ref,
                "severity": incident_row.severity,
                "incident_type": incident_row.incident_type,
                "source_ip_demo": incident_row.source_ip_demo,
            },
            is_simulation=is_simulation,
        )
    if customer.user_id:
        await event_bus.publish(
            channel="customer.activity",
            event_type="customer.transaction",
            target_roles=["customer"],
            target_customer_id=customer.customer_id,
            payload=tx_event_payload,
            is_simulation=is_simulation,
        )

    return {
        "idempotent_replay": False,
        "transaction_id": tx.transaction_id,
        "source_event_id": tx.source_event_id,
        "status": tx.status,
        "score": score_res,
        "alert_id": alert_row.alert_id if alert_row else None,
        "incident_id": incident_row.incident_id if incident_row else None,
    }
