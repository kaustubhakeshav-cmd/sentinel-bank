"""Customer Secure Banking Portal endpoints with strict ownership enforcement."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.deps import get_current_principal, require_roles
from app.core.rbac import Principal
from app.db.audit import record_audit_event
from app.db.models import (
    Account,
    Alert,
    AnomalyScore,
    Beneficiary,
    Case,
    CaseAlertLink,
    Customer,
    CustomerProfile,
    ForensicIncident,
    InAppNotification,
    LoginActivity,
    NotificationPreference,
    SessionRecord,
    Transaction,
    User,
    next_ref_code,
)
from app.db.session import get_db
from app.domains.transactions.service import ingest_and_score_transaction

router = APIRouter(prefix="/api/v1/customer", tags=["customer"])


class TransferRequest(BaseModel):
    amount_inr: float = Field(gt=0, le=5_000_000)
    channel: str = Field(default="UPI", max_length=32)
    category: str = Field(default="peer_transfer", max_length=48)
    counterparty_ref_masked: str = Field(min_length=2, max_length=64)
    location_bucket: str = Field(default="IN-MH", max_length=64)
    device_id: str = Field(default="dev-ananya-pixel", max_length=64)


class ConfirmTxRequest(BaseModel):
    recognized: bool
    note: str = Field(default="", max_length=240)


class ReportSuspiciousRequest(BaseModel):
    reason: str = Field(min_length=4, max_length=400)


class BeneficiaryIn(BaseModel):
    alias_name: str = Field(min_length=2, max_length=120)
    account_ref_masked: str = Field(min_length=4, max_length=64)
    bank_code: str = Field(default="SENTINEL-SIM", max_length=32)


class LimitsUpdateIn(BaseModel):
    daily_limit_inr: float = Field(ge=1000, le=5_000_000)
    tx_alert_threshold_inr: float = Field(ge=100, le=2_500_000)


class NotifPrefsIn(BaseModel):
    unusual_spending_alerts: bool
    new_device_alerts: bool
    security_digest: bool
    channel_in_app: bool


def _require_customer_entity(db: Session, principal: Principal) -> tuple[Customer, Account]:
    if not principal.customer_id:
        raise HTTPException(status_code=403, detail="Customer account profile not linked")
    cust = db.get(Customer, principal.customer_id)
    if not cust:
        raise HTTPException(status_code=404, detail="Customer profile not found")
    acc = db.execute(select(Account).where(Account.customer_id == cust.customer_id).limit(1)).scalar_one_or_none()
    if not acc:
        raise HTTPException(status_code=404, detail="Customer account not found")
    return cust, acc


@router.get("/overview")
def get_customer_overview(
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust, acc = _require_customer_entity(db, principal)
    user = db.get(User, principal.user_id)

    txs = (
        db.execute(
            select(Transaction)
            .where(Transaction.customer_id == cust.customer_id)
            .order_by(desc(Transaction.occurred_at))
        )
        .scalars()
        .all()
    )

    by_category: dict[str, float] = defaultdict(float)
    under_review_count = 0
    for t in txs:
        by_category[t.category] += round(t.amount_minor / 100.0, 2)
        if t.status == "under_review":
            under_review_count += 1

    active_sessions = (
        db.execute(
            select(SessionRecord).where(SessionRecord.user_id == principal.user_id, SessionRecord.is_revoked.is_(False))
        )
        .scalars()
        .all()
    )
    new_device_logins = (
        db.execute(
            select(LoginActivity).where(LoginActivity.user_id == principal.user_id, LoginActivity.is_new_device.is_(True))
        )
        .scalars()
        .all()
    )
    prof = db.execute(select(CustomerProfile).where(CustomerProfile.customer_id == cust.customer_id)).scalar_one_or_none()

    # Real computed Security Scorecard (0-100)
    score_points = 40  # Baseline password + server session
    score_factors = []
    if user and user.mfa_enabled:
        score_points += 30
        score_factors.append({"label": "Two-factor authentication (TOTP)", "status": "enabled", "points": 30})
    else:
        score_factors.append({"label": "Two-factor authentication (TOTP)", "status": "action_needed", "points": 0})

    if len(active_sessions) <= 2:
        score_points += 15
        score_factors.append({"label": "Active session hygiene (<=2 active devices)", "status": "good", "points": 15})
    else:
        score_points += 5
        score_factors.append({"label": "Multiple active sessions detected", "status": "review", "points": 5})

    if cust.tx_alert_threshold_minor <= 5_000_000:
        score_points += 15
        score_factors.append({"label": "Proactive unusual-spending threshold set", "status": "good", "points": 15})
    else:
        score_factors.append({"label": "High spending alert threshold", "status": "review", "points": 0})

    return {
        "prototype_notice": "Simulated academic banking balances and transactions only — not a live bank account.",
        "customer": {
            "customer_id": cust.customer_id,
            "customer_code": cust.customer_code,
            "full_name": cust.full_name,
            "home_region": cust.home_region,
            "status": cust.status,
            "daily_limit_inr": round(cust.daily_limit_minor / 100.0, 2),
            "tx_alert_threshold_inr": round(cust.tx_alert_threshold_minor / 100.0, 2),
            "median_spend_inr": round((prof.median_amount_minor if prof else 150000) / 100.0, 2),
        },
        "account": {
            "account_id": acc.account_id,
            "account_number_masked": acc.account_number_masked,
            "available_balance_inr": round(acc.balance_minor / 100.0, 2),
            "currency": acc.currency,
            "status": acc.status,
        },
        "stats": {
            "total_transactions": len(txs),
            "under_review_count": under_review_count,
            "active_sessions": len(active_sessions),
            "new_device_alerts": len(new_device_logins),
        },
        "category_breakdown": [{"category": k, "amount_inr": round(v, 2)} for k, v in sorted(by_category.items())],
        "security_scorecard": {
            "score": min(100, score_points),
            "mfa_enabled": bool(user.mfa_enabled) if user else False,
            "factors": score_factors,
        },
    }


@router.post("/transfer")
async def create_simulated_transfer(
    payload: TransferRequest,
    request: Request,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust, acc = _require_customer_entity(db, principal)
    if cust.status != "active":
        raise HTTPException(
            status_code=403,
            detail=f"Simulated account is currently '{cust.status}'. Protective review prevents outbound transfers.",
        )

    amt_minor = int(round(payload.amount_inr * 100))
    if amt_minor > acc.balance_minor:
        raise HTTPException(status_code=400, detail="Insufficient simulated available balance")
    if amt_minor > cust.daily_limit_minor:
        raise HTTPException(status_code=400, detail="Transfer exceeds configured daily limit")

    res = await ingest_and_score_transaction(
        db,
        account=acc,
        customer=cust,
        amount_minor=amt_minor,
        currency="INR",
        transaction_type="debit",
        channel=payload.channel,
        category=payload.category,
        counterparty_ref_masked=payload.counterparty_ref_masked,
        occurred_at=datetime.now(timezone.utc),
        location_bucket=payload.location_bucket,
        device_id=payload.device_id,
        source_ip_demo="198.51.100.14",
        source_event_id=f"CUST-TX-{uuid.uuid4().hex[:10]}",
        actor_id=principal.user_id,
        actor_role=principal.role,
        request_id=getattr(request.state, "request_id", "customer-transfer"),
        is_simulation=True,
    )

    # Deduct simulated balance only if not placed under review
    if res.get("status") == "completed":
        acc.balance_minor -= amt_minor
        db.commit()

    return {
        **res,
        "available_balance_inr": round(acc.balance_minor / 100.0, 2),
    }


@router.post("/transactions/{transaction_id}/confirm")
def confirm_transaction(
    transaction_id: str,
    payload: ConfirmTxRequest,
    request: Request,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust, _ = _require_customer_entity(db, principal)
    tx = db.get(Transaction, transaction_id)
    if not tx or tx.customer_id != cust.customer_id:
        raise HTTPException(status_code=404, detail="Transaction not found")

    if payload.recognized:
        tx.status = "confirmed_by_customer"
        action = "customer.transaction.confirmed"
    else:
        tx.status = "under_review"
        action = "customer.transaction.disputed"

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action=action,
        resource_type="transaction",
        resource_id=tx.transaction_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "cust-confirm"),
        metadata={"note": payload.note},
    )
    db.commit()
    return {"transaction_id": tx.transaction_id, "status": tx.status}


@router.post("/transactions/{transaction_id}/report-suspicious")
def report_suspicious_transaction(
    transaction_id: str,
    payload: ReportSuspiciousRequest,
    request: Request,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust, _ = _require_customer_entity(db, principal)
    tx = db.get(Transaction, transaction_id)
    if not tx or tx.customer_id != cust.customer_id:
        raise HTTPException(status_code=404, detail="Transaction not found")

    tx.status = "under_review"
    sc = db.execute(
        select(AnomalyScore).where(AnomalyScore.transaction_id == tx.transaction_id).order_by(desc(AnomalyScore.scored_at)).limit(1)
    ).scalar_one_or_none()
    if not sc:
        raise HTTPException(status_code=400, detail="Transaction score record missing")

    alert = Alert(
        transaction_id=tx.transaction_id,
        customer_id=cust.customer_id,
        score_id=sc.score_id,
        risk_band="high",
        status="open",
        source="customer_report",
        escalated_to_role="analyst",
    )
    db.add(alert)
    db.flush()

    case = Case(
        case_ref=next_ref_code(db, Case.case_ref, "CASE-2026-"),
        title=f"Customer-reported suspicious transaction {tx.source_event_id}",
        priority="high",
        status="new",
        customer_id=cust.customer_id,
        version=1,
    )
    db.add(case)
    db.flush()
    db.add(CaseAlertLink(case_id=case.case_id, alert_id=alert.alert_id))

    inc = ForensicIncident(
        incident_ref=next_ref_code(db, ForensicIncident.incident_ref, "INC-2026-"),
        title=f"Customer Report: Unauthorized Transfer Claim ({tx.source_event_id})",
        severity="high",
        incident_type="unauthorized_transfer",
        status="detected",
        customer_id=cust.customer_id,
        related_transaction_id=tx.transaction_id,
        source_ip_demo=tx.source_ip_demo or "198.51.100.14",
        device_ref=tx.device_id or "unknown",
        geo_origin=cust.home_region,
        geo_target=tx.location_bucket or cust.home_region,
        mitre_tactic="Customer Dispute / Unauthorized Transfer",
        is_simulation=True,
        timeline_json=[{"ts": datetime.now(timezone.utc).isoformat(), "source": "customer_portal", "event": payload.reason}],
    )
    db.add(inc)

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="customer.suspicious_tx.reported",
        resource_type="transaction",
        resource_id=tx.transaction_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "cust-report"),
        metadata={"case_ref": case.case_ref, "incident_ref": inc.incident_ref},
    )
    db.commit()
    return {
        "status": "reported",
        "case_ref": case.case_ref,
        "incident_ref": inc.incident_ref,
        "message": "Your report created an investigation case for authorized fraud & forensics staff. (Prototype boundary: no real bank transfer reversal occurs.)",
    }


@router.post("/protection-request")
def request_temporary_protection(
    request: Request,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust, _ = _require_customer_entity(db, principal)
    cust.status = "protected_review" if cust.status == "active" else "active"
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="customer.protection.toggled",
        resource_type="customer",
        resource_id=cust.customer_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "cust-protect"),
        metadata={"new_status": cust.status},
    )
    db.commit()
    return {
        "customer_status": cust.status,
        "message": f"Simulated account protection status is now '{cust.status}'.",
    }


@router.get("/beneficiaries")
def list_beneficiaries(principal: Principal = Depends(require_roles("customer")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    cust, _ = _require_customer_entity(db, principal)
    rows = db.execute(select(Beneficiary).where(Beneficiary.customer_id == cust.customer_id)).scalars().all()
    return [
        {
            "beneficiary_id": b.beneficiary_id,
            "alias_name": b.alias_name,
            "account_ref_masked": b.account_ref_masked,
            "bank_code": b.bank_code,
            "is_trusted": b.is_trusted,
            "created_at": b.created_at.isoformat(),
        }
        for b in rows
    ]


@router.post("/beneficiaries")
def add_beneficiary(
    payload: BeneficiaryIn,
    request: Request,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust, _ = _require_customer_entity(db, principal)
    b = Beneficiary(
        customer_id=cust.customer_id,
        alias_name=payload.alias_name,
        account_ref_masked=payload.account_ref_masked,
        bank_code=payload.bank_code,
        is_trusted=True,
    )
    db.add(b)
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="customer.beneficiary.added",
        resource_type="beneficiary",
        resource_id=payload.account_ref_masked,
        outcome="success",
        request_id=getattr(request.state, "request_id", "add-ben"),
    )
    db.commit()
    return {"beneficiary_id": b.beneficiary_id, "alias_name": b.alias_name, "account_ref_masked": b.account_ref_masked}


@router.delete("/beneficiaries/{beneficiary_id}")
def delete_beneficiary(
    beneficiary_id: str,
    request: Request,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    cust, _ = _require_customer_entity(db, principal)
    b = db.get(Beneficiary, beneficiary_id)
    if not b or b.customer_id != cust.customer_id:
        raise HTTPException(status_code=404, detail="Beneficiary not found")
    db.delete(b)
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="customer.beneficiary.deleted",
        resource_type="beneficiary",
        resource_id=beneficiary_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "del-ben"),
    )
    db.commit()
    return {"status": "deleted"}


@router.patch("/limits")
def update_limits(
    payload: LimitsUpdateIn,
    request: Request,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust, _ = _require_customer_entity(db, principal)
    cust.daily_limit_minor = int(round(payload.daily_limit_inr * 100))
    cust.tx_alert_threshold_minor = int(round(payload.tx_alert_threshold_inr * 100))
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="customer.limits.updated",
        resource_type="customer",
        resource_id=cust.customer_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "upd-limits"),
    )
    db.commit()
    return {
        "daily_limit_inr": round(cust.daily_limit_minor / 100.0, 2),
        "tx_alert_threshold_inr": round(cust.tx_alert_threshold_minor / 100.0, 2),
    }


@router.get("/login-history")
def get_login_history(principal: Principal = Depends(require_roles("customer")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = (
        db.execute(
            select(LoginActivity)
            .where(LoginActivity.user_id == principal.user_id)
            .order_by(desc(LoginActivity.occurred_at))
            .limit(25)
        )
        .scalars()
        .all()
    )
    return [
        {
            "login_id": r.login_id,
            "success": r.success,
            "failure_reason": r.failure_reason,
            "ip_demo": r.ip_demo,
            "location_bucket": r.location_bucket,
            "device_fingerprint": r.device_fingerprint,
            "is_new_device": r.is_new_device,
            "occurred_at": r.occurred_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/notifications")
def get_notifications(principal: Principal = Depends(require_roles("customer")), db: Session = Depends(get_db)) -> dict[str, Any]:
    notifs = (
        db.execute(
            select(InAppNotification)
            .where(InAppNotification.user_id == principal.user_id)
            .order_by(desc(InAppNotification.created_at))
            .limit(30)
        )
        .scalars()
        .all()
    )
    prefs = db.execute(select(NotificationPreference).where(NotificationPreference.user_id == principal.user_id)).scalar_one_or_none()
    return {
        "items": [
            {
                "notif_id": n.notif_id,
                "title": n.title,
                "message": n.message,
                "severity": n.severity,
                "is_read": n.is_read,
                "created_at": n.created_at.isoformat(),
            }
            for n in notifs
        ],
        "preferences": {
            "unusual_spending_alerts": prefs.unusual_spending_alerts if prefs else True,
            "new_device_alerts": prefs.new_device_alerts if prefs else True,
            "security_digest": prefs.security_digest if prefs else True,
            "channel_in_app": prefs.channel_in_app if prefs else True,
        },
    }


@router.patch("/notifications/preferences")
def update_notification_preferences(
    payload: NotifPrefsIn,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    prefs = db.execute(select(NotificationPreference).where(NotificationPreference.user_id == principal.user_id)).scalar_one_or_none()
    if not prefs:
        prefs = NotificationPreference(user_id=principal.user_id)
        db.add(prefs)
    prefs.unusual_spending_alerts = payload.unusual_spending_alerts
    prefs.new_device_alerts = payload.new_device_alerts
    prefs.security_digest = payload.security_digest
    prefs.channel_in_app = payload.channel_in_app
    db.commit()
    return payload.model_dump()


@router.post("/notifications/{notif_id}/read")
def mark_notification_read(
    notif_id: str,
    principal: Principal = Depends(require_roles("customer")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    n = db.get(InAppNotification, notif_id)
    if not n or n.user_id != principal.user_id:
        raise HTTPException(status_code=404, detail="Notification not found")
    n.is_read = True
    db.commit()
    return {"status": "read"}


@router.get("/phishing-quiz")
def get_phishing_awareness_scenarios(_principal: Principal = Depends(get_current_principal)) -> list[dict[str, Any]]:
    return [
        {
            "id": "phish-1",
            "scenario": "SMS claiming 'Your SENTINEL KYC expires in 2 hours — click bit.ly/kyc-verify-now and enter OTP.'",
            "is_phishing": True,
            "red_flags": ["Urgency threat", "Shortened non-bank URL", "Requests OTP/PIN"],
            "guidance": "Legitimate banks never ask for OTPs, passwords, or PINs via SMS links.",
        },
        {
            "id": "phish-2",
            "scenario": "In-app alert inside your authenticated Sentinel Portal asking you to tap 'Recognize' or 'Report' on an ₹84,500 transfer.",
            "is_phishing": False,
            "red_flags": [],
            "guidance": "Confirming activity inside your authenticated banking app without entering passwords/OTP is safe.",
        },
        {
            "id": "phish-3",
            "scenario": "Voice caller claiming to be 'Fraud Desk' asking you to install AnyDesk/TeamViewer to cancel a transfer.",
            "is_phishing": True,
            "red_flags": ["Remote-access app request", "Social engineering pressure"],
            "guidance": "Never install remote screen-sharing software for anyone claiming to reverse a payment.",
        },
    ]
