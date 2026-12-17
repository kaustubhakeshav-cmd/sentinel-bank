"""Fraud Analyst Intelligence Lab endpoints: alerts, customer behavioral profiles, cases, and safe exports."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.deps import require_capability
from app.core.rbac import Principal
from app.db.audit import record_audit_event
from app.db.models import (
    Alert,
    AnomalyScore,
    Case,
    CaseAlertLink,
    CaseNote,
    Customer,
    CustomerProfile,
    Device,
    Transaction,
    next_ref_code,
)
from app.db.session import get_db
from app.domains.detection.scoring import scoring_service

router = APIRouter(prefix="/api/v1/analyst", tags=["analyst"])

VALID_CASE_TRANSITIONS: dict[str, set[str]] = {
    "new": {"triaged", "investigating", "escalated", "false_positive", "resolved"},
    "triaged": {"investigating", "escalated", "false_positive", "resolved"},
    "investigating": {"escalated", "resolved", "false_positive", "triaged"},
    "escalated": {"investigating", "resolved", "false_positive"},
    "resolved": {"investigating"},  # Reopening creates audited transition
    "false_positive": {"investigating"},
}


class CaseCreateIn(BaseModel):
    title: str = Field(min_length=5, max_length=200)
    priority: str = Field(default="high", pattern="^(low|medium|high|critical)$")
    alert_ids: list[str] = Field(min_length=1)
    initial_note: str = Field(default="", max_length=1000)


class CasePatchIn(BaseModel):
    status: str = Field(pattern="^(new|triaged|investigating|escalated|resolved|false_positive)$")
    priority: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    resolution_category: str | None = Field(default=None, max_length=64)
    reason: str = Field(min_length=3, max_length=500)
    expected_version: int = Field(ge=1)


class CaseNoteIn(BaseModel):
    content: str = Field(min_length=2, max_length=1500)
    note_type: str = Field(default="note", pattern="^(note|verification|ai_draft)$")


def _csv_safe_cell(val: Any) -> str:
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@router.get("/dashboard")
def get_analyst_dashboard(
    _principal: Principal = Depends(require_capability("alert.read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alerts = db.execute(select(Alert)).scalars().all()
    cases = db.execute(select(Case)).scalars().all()
    scores = db.execute(select(AnomalyScore).order_by(desc(AnomalyScore.scored_at)).limit(200)).scalars().all()

    by_band = {"low": 0, "medium": 0, "high": 0, "insufficient_data": 0, "scoring_unavailable": 0}
    disagreements = 0
    for s in scores:
        by_band[s.risk_band] = by_band.get(s.risk_band, 0) + 1
        if abs(s.isolation_forest_score - s.lof_score) >= 0.35:
            disagreements += 1

    return {
        "queue_summary": {
            "open_alerts": sum(1 for a in alerts if a.status == "open"),
            "high_risk_alerts": sum(1 for a in alerts if a.risk_band == "high"),
            "active_cases": sum(1 for c in cases if c.status not in ("resolved", "false_positive")),
            "false_positives_marked": sum(1 for c in cases if c.status == "false_positive"),
            "if_vs_lof_disagreements": disagreements,
        },
        "risk_distribution": [{"band": k, "count": v} for k, v in by_band.items()],
        "model_metrics": scoring_service.evaluation.get("test", {}),
        "active_model_version": scoring_service.active_version,
        "caveat": "Anomaly scores highlight statistical/isolation deviation for human review and are not calibrated fraud probabilities.",
    }


@router.get("/alerts")
def list_alerts(
    risk_band: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    _principal: Principal = Depends(require_capability("alert.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(Alert).order_by(desc(Alert.created_at))
    if risk_band:
        stmt = stmt.where(Alert.risk_band == risk_band)
    if status_filter:
        stmt = stmt.where(Alert.status == status_filter)
    rows = db.execute(stmt.limit(100)).scalars().all()

    out = []
    for a in rows:
        tx = db.get(Transaction, a.transaction_id)
        sc = db.get(AnomalyScore, a.score_id)
        cust = db.get(Customer, a.customer_id)
        out.append(
            {
                "alert_id": a.alert_id,
                "transaction_id": a.transaction_id,
                "source_event_id": tx.source_event_id if tx else None,
                "customer_id": a.customer_id,
                "customer_code": cust.customer_code if cust else a.customer_id,
                "customer_name": cust.full_name if cust else "Unknown",
                "amount_inr": round(tx.amount_minor / 100.0, 2) if tx else 0.0,
                "channel": tx.channel if tx else "UNKNOWN",
                "risk_band": a.risk_band,
                "status": a.status,
                "source": a.source,
                "assigned_analyst_id": a.assigned_analyst_id,
                "escalated_to_role": a.escalated_to_role,
                "combined_risk_score": sc.combined_risk_score if sc else 0.0,
                "isolation_forest_score": sc.isolation_forest_score if sc else 0.0,
                "lof_score": sc.lof_score if sc else 0.0,
                "random_forest_score": sc.random_forest_score if sc else 0.0,
                "statistical_zscore": sc.statistical_zscore if sc else 0.0,
                "reason_codes": sc.reason_codes_json if sc else [],
                "explanation_text": sc.explanation_text if sc else "",
                "created_at": a.created_at.isoformat(),
            }
        )
    return out


@router.post("/alerts/{alert_id}/assign")
def assign_alert_to_self(
    alert_id: str,
    request: Request,
    principal: Principal = Depends(require_capability("alert.assign")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.assigned_analyst_id = principal.user_id
    if alert.status == "open":
        alert.status = "assigned"
    alert.updated_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="analyst.alert.assigned",
        resource_type="alert",
        resource_id=alert_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "assign-alert"),
    )
    db.commit()
    return {"alert_id": alert.alert_id, "assigned_analyst_id": alert.assigned_analyst_id, "status": alert.status}


@router.get("/customers/{customer_id}/profile")
def get_customer_behaviour_profile(
    customer_id: str,
    _principal: Principal = Depends(require_capability("customer.profile.read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust = db.get(Customer, customer_id)
    if not cust:
        raise HTTPException(status_code=404, detail="Customer not found")
    prof = db.execute(select(CustomerProfile).where(CustomerProfile.customer_id == customer_id)).scalar_one_or_none()
    devices = db.execute(select(Device).where(Device.customer_id == customer_id)).scalars().all()
    txs = (
        db.execute(
            select(Transaction).where(Transaction.customer_id == customer_id).order_by(desc(Transaction.occurred_at)).limit(40)
        )
        .scalars()
        .all()
    )

    hour_buckets = [0] * 24
    channel_counts: dict[str, int] = {}
    for t in txs:
        hour_buckets[t.occurred_at.hour] += 1
        channel_counts[t.channel] = channel_counts.get(t.channel, 0) + 1

    return {
        "customer_id": cust.customer_id,
        "customer_code": cust.customer_code,
        "full_name": cust.full_name,
        "home_region": cust.home_region,
        "status": cust.status,
        "profile": {
            "profile_version": prof.profile_version if prof else 1,
            "observation_count": prof.observation_count if prof else len(txs),
            "median_amount_inr": round((prof.median_amount_minor if prof else 150000) / 100.0, 2),
            "mad_amount_inr": round((prof.mad_amount_minor if prof else 50000) / 100.0, 2),
            "last_location": prof.last_location if prof else cust.home_region,
            "quality_flag": prof.quality_flag if prof else "insufficient_history",
        },
        "devices": [
            {
                "device_id": d.device_id,
                "device_label": d.device_label,
                "os_family": d.os_family,
                "is_trusted": d.is_trusted,
            }
            for d in devices
        ],
        "hourly_distribution": [{"hour": h, "count": hour_buckets[h]} for h in range(24)],
        "channel_mix": [{"channel": k, "count": v} for k, v in channel_counts.items()],
        "recent_transactions": [
            {
                "transaction_id": t.transaction_id,
                "source_event_id": t.source_event_id,
                "amount_inr": round(t.amount_minor / 100.0, 2),
                "channel": t.channel,
                "location_bucket": t.location_bucket,
                "device_id": t.device_id,
                "status": t.status,
                "occurred_at": t.occurred_at.isoformat(),
            }
            for t in txs[:15]
        ],
    }


@router.get("/cases")
def list_cases(
    _principal: Principal = Depends(require_capability("case.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    cases = db.execute(select(Case).order_by(desc(Case.updated_at))).scalars().all()
    out = []
    for c in cases:
        cust = db.get(Customer, c.customer_id)
        notes = db.execute(select(CaseNote).where(CaseNote.case_id == c.case_id)).scalars().all()
        links = db.execute(select(CaseAlertLink).where(CaseAlertLink.case_id == c.case_id)).scalars().all()
        out.append(
            {
                "case_id": c.case_id,
                "case_ref": c.case_ref,
                "title": c.title,
                "priority": c.priority,
                "status": c.status,
                "version": c.version,
                "customer_id": c.customer_id,
                "customer_code": cust.customer_code if cust else c.customer_id,
                "customer_name": cust.full_name if cust else "Unknown",
                "assigned_analyst_id": c.assigned_analyst_id,
                "resolution_category": c.resolution_category,
                "linked_alert_ids": [lk.alert_id for lk in links],
                "note_count": len(notes),
                "created_at": c.created_at.isoformat(),
                "updated_at": c.updated_at.isoformat(),
            }
        )
    return out


@router.post("/cases")
def create_case(
    payload: CaseCreateIn,
    request: Request,
    principal: Principal = Depends(require_capability("case.create")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    first_alert = db.get(Alert, payload.alert_ids[0])
    if not first_alert:
        raise HTTPException(status_code=404, detail="Referenced alert not found")

    case = Case(
        case_ref=next_ref_code(db, Case.case_ref, "CASE-2026-"),
        title=payload.title,
        priority=payload.priority,
        status="new",
        assigned_analyst_id=principal.user_id,
        customer_id=first_alert.customer_id,
        version=1,
    )
    db.add(case)
    db.flush()

    for aid in set(payload.alert_ids):
        al = db.get(Alert, aid)
        if al:
            al.status = "under_review"
            al.assigned_analyst_id = principal.user_id
            db.add(CaseAlertLink(case_id=case.case_id, alert_id=aid))

    if payload.initial_note.strip():
        db.add(
            CaseNote(
                case_id=case.case_id,
                author_id=principal.user_id,
                author_role=principal.role,
                note_type="note",
                content=payload.initial_note.strip(),
            )
        )

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="analyst.case.created",
        resource_type="case",
        resource_id=case.case_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "case-create"),
        metadata={"case_ref": case.case_ref, "alerts": payload.alert_ids},
    )
    db.commit()
    return {"case_id": case.case_id, "case_ref": case.case_ref, "version": case.version, "status": case.status}


@router.get("/cases/{case_id}")
def get_case_detail(
    case_id: str,
    _principal: Principal = Depends(require_capability("case.read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    cust = db.get(Customer, case.customer_id)
    links = db.execute(select(CaseAlertLink).where(CaseAlertLink.case_id == case_id)).scalars().all()
    notes = (
        db.execute(select(CaseNote).where(CaseNote.case_id == case_id).order_by(CaseNote.created_at.asc())).scalars().all()
    )

    linked_alerts = []
    for lk in links:
        al = db.get(Alert, lk.alert_id)
        if not al:
            continue
        tx = db.get(Transaction, al.transaction_id)
        sc = db.get(AnomalyScore, al.score_id)
        linked_alerts.append(
            {
                "alert_id": al.alert_id,
                "transaction_id": al.transaction_id,
                "source_event_id": tx.source_event_id if tx else None,
                "amount_inr": round(tx.amount_minor / 100.0, 2) if tx else 0.0,
                "channel": tx.channel if tx else None,
                "risk_band": al.risk_band,
                "status": al.status,
                "combined_risk_score": sc.combined_risk_score if sc else 0.0,
                "reason_codes": sc.reason_codes_json if sc else [],
                "explanation_text": sc.explanation_text if sc else "",
            }
        )

    return {
        "case_id": case.case_id,
        "case_ref": case.case_ref,
        "title": case.title,
        "priority": case.priority,
        "status": case.status,
        "version": case.version,
        "resolution_category": case.resolution_category,
        "customer_id": case.customer_id,
        "customer_code": cust.customer_code if cust else case.customer_id,
        "customer_name": cust.full_name if cust else "Unknown",
        "linked_alerts": linked_alerts,
        "notes": [
            {
                "note_id": n.note_id,
                "author_id": n.author_id,
                "author_role": n.author_role,
                "note_type": n.note_type,
                "content": n.content,
                "created_at": n.created_at.isoformat(),
            }
            for n in notes
        ],
        "created_at": case.created_at.isoformat(),
        "updated_at": case.updated_at.isoformat(),
    }


@router.patch("/cases/{case_id}")
def update_case_workflow(
    case_id: str,
    payload: CasePatchIn,
    request: Request,
    principal: Principal = Depends(require_capability("case.update")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if case.version != payload.expected_version:
        raise HTTPException(
            status_code=409,
            detail=f"Optimistic concurrency conflict: case was updated to version {case.version}. Refresh and retry.",
        )

    allowed = VALID_CASE_TRANSITIONS.get(case.status, set())
    if payload.status != case.status and payload.status not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid case transition from '{case.status}' to '{payload.status}'",
        )

    prev_status = case.status
    case.status = payload.status
    if payload.priority:
        case.priority = payload.priority
    if payload.resolution_category:
        case.resolution_category = payload.resolution_category
    elif payload.status == "false_positive":
        case.resolution_category = "false_positive_expected_behaviour"
    case.version += 1
    case.updated_at = datetime.now(timezone.utc)

    # Propagate analyst decision cleanly to linked alerts & transaction without erasing original AnomalyScore!
    links = db.execute(select(CaseAlertLink).where(CaseAlertLink.case_id == case_id)).scalars().all()
    for lk in links:
        al = db.get(Alert, lk.alert_id)
        if not al:
            continue
        if payload.status in ("false_positive", "resolved", "escalated"):
            al.status = payload.status
            al.updated_at = datetime.now(timezone.utc)
        tx = db.get(Transaction, al.transaction_id)
        if tx:
            if payload.status == "false_positive":
                tx.status = "completed"
            elif payload.status == "resolved" and payload.resolution_category == "confirmed_fraud":
                tx.status = "declined"

    db.add(
        CaseNote(
            case_id=case.case_id,
            author_id=principal.user_id,
            author_role=principal.role,
            note_type="verification",
            content=f"Transition {prev_status} -> {payload.status}: {payload.reason}",
        )
    )

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="analyst.case.updated",
        resource_type="case",
        resource_id=case.case_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "case-patch"),
        metadata={"prev_status": prev_status, "new_status": payload.status, "reason": payload.reason, "version": case.version},
    )
    db.commit()
    return {"case_id": case.case_id, "status": case.status, "version": case.version}


@router.post("/cases/{case_id}/notes")
def append_case_note(
    case_id: str,
    payload: CaseNoteIn,
    request: Request,
    principal: Principal = Depends(require_capability("case.note")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    note = CaseNote(
        case_id=case.case_id,
        author_id=principal.user_id,
        author_role=principal.role,
        note_type=payload.note_type,
        content=payload.content,
    )
    db.add(note)
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="analyst.case.note_added",
        resource_type="case",
        resource_id=case_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "case-note"),
    )
    db.commit()
    return {"note_id": note.note_id, "created_at": note.created_at.isoformat()}


@router.get("/cases/{case_id}/export")
def export_case_report(
    case_id: str,
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    request: Request = None,
    principal: Principal = Depends(require_capability("case.export")),
    db: Session = Depends(get_db),
) -> Response:
    detail = get_case_detail(case_id, principal, db)
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="analyst.case.exported",
        resource_type="case",
        resource_id=case_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "case-export") if request else "case-export",
        metadata={"format": format},
    )
    db.commit()

    if format == "json":
        import json

        body = json.dumps(
            {
                **detail,
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "model_version": scoring_service.active_version,
                "prototype_notice": "Academic prototype investigation export; synthetic records only.",
            },
            indent=2,
        )
        return Response(
            content=body,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{detail["case_ref"]}-report.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["CaseRef", "Status", "Priority", "CustomerCode", "AlertID", "SourceEventID", "AmountINR", "Channel", "RiskBand", "Score", "Reasons"])
    for al in detail["linked_alerts"] or [{}]:
        writer.writerow(
            [
                _csv_safe_cell(detail["case_ref"]),
                _csv_safe_cell(detail["status"]),
                _csv_safe_cell(detail["priority"]),
                _csv_safe_cell(detail["customer_code"]),
                _csv_safe_cell(al.get("alert_id", "")),
                _csv_safe_cell(al.get("source_event_id", "")),
                _csv_safe_cell(al.get("amount_inr", "")),
                _csv_safe_cell(al.get("channel", "")),
                _csv_safe_cell(al.get("risk_band", "")),
                _csv_safe_cell(al.get("combined_risk_score", "")),
                _csv_safe_cell(";".join(al.get("reason_codes", []))),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{detail["case_ref"]}-report.csv"'},
    )
