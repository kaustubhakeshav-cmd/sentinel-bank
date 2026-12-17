"""Cyber Forensics Investigation Centre, Threat Simulation Lab, SHA-256 Evidence Locker, and Chain-of-Custody."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from typing import Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.deps import require_capability
from app.core.rbac import Principal
from app.db.audit import record_audit_event, verify_audit_chain
from app.db.models import (
    Account,
    AnomalyScore,
    CustodyEvent,
    Customer,
    Device,
    EvidenceRecord,
    ForensicIncident,
    LoginActivity,
    SessionRecord,
    Transaction,
    next_ref_code,
)
from app.db.session import get_db
from app.domains.transactions.service import ingest_and_score_transaction
from app.domains.ws.bus import event_bus

router = APIRouter(prefix="/api/v1/forensics", tags=["forensics"])

REGION_COORDS: dict[str, dict[str, Any]] = {
    "IN-MH": {"label": "Mumbai (IN-MH)", "lat": 19.076, "lon": 72.877, "x": 68, "y": 46},
    "IN-KA": {"label": "Bengaluru (IN-KA)", "lat": 12.971, "lon": 77.594, "x": 70, "y": 54},
    "IN-DL": {"label": "Delhi (IN-DL)", "lat": 28.613, "lon": 77.209, "x": 69, "y": 38},
    "IN-TN": {"label": "Chennai (IN-TN)", "lat": 13.082, "lon": 80.270, "x": 72, "y": 54},
    "SIM-FOREIGN-EU": {"label": "Frankfurt Sim Exit (EU)", "lat": 50.110, "lon": 8.682, "x": 49, "y": 24},
    "SIM-FOREIGN-US": {"label": "New York Sim Exit (US)", "lat": 40.712, "lon": -74.006, "x": 24, "y": 30},
}


class IncidentPatchIn(BaseModel):
    status: str = Field(
        pattern="^(detected|validated|scoped|preserved|contained|investigated|recovered|closed)$"
    )
    severity: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    containment_action: str | None = Field(default=None, max_length=200)
    suspend_sim_customer: bool = False
    timeline_note: str = Field(default="", max_length=400)


class EvidenceCollectIn(BaseModel):
    incident_id: str | None = None
    case_id: str | None = None
    transaction_id: str | None = None
    description: str = Field(min_length=4, max_length=400)


class SimulateScenarioIn(BaseModel):
    scenario_id: str = Field(
        pattern="^(credential_stuffing|account_takeover|burst_velocity|impossible_travel|phishing_transfer)$"
    )
    target_customer_id: str = Field(default="cust-ananya-001")


def _safe_vault_path(storage_ref: str) -> Path:
    settings = get_settings()
    base = settings.evidence_dir_path.resolve()
    target = (base / Path(storage_ref).name).resolve()
    if target.parent != base:
        raise HTTPException(status_code=400, detail="Invalid evidence storage path")
    return target


@router.get("/dashboard")
def get_forensics_dashboard(
    _principal: Principal = Depends(require_capability("incident.read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    incidents = db.execute(select(ForensicIncident).order_by(desc(ForensicIncident.detected_at))).scalars().all()
    evidence = db.execute(select(EvidenceRecord)).scalars().all()
    logins = db.execute(select(LoginActivity).order_by(desc(LoginActivity.occurred_at)).limit(100)).scalars().all()
    devices = db.execute(select(Device)).scalars().all()

    sev_counts = Counter(i.severity for i in incidents)
    tactic_counts = Counter(i.mitre_tactic for i in incidents)
    ip_counts = Counter(i.source_ip_demo for i in incidents)
    for lg in logins:
        if not lg.success:
            ip_counts[lg.ip_demo] += 1

    # Geographic anomalies
    geo_jumps = []
    for inc in incidents[:15]:
        o = REGION_COORDS.get(inc.geo_origin, REGION_COORDS["IN-MH"])
        t = REGION_COORDS.get(inc.geo_target, REGION_COORDS["SIM-FOREIGN-EU"])
        geo_jumps.append(
            {
                "incident_ref": inc.incident_ref,
                "severity": inc.severity,
                "origin_code": inc.geo_origin,
                "target_code": inc.geo_target,
                "origin": o,
                "target": t,
                "is_cross_region": inc.geo_origin != inc.geo_target,
                "detected_at": inc.detected_at.isoformat(),
            }
        )

    # Network Attack Topology Graph (entities: Customer <-> Device <-> IP <-> Incident)
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for inc in incidents[:12]:
        ip_id = f"ip:{inc.source_ip_demo}"
        dev_id = f"dev:{inc.device_ref}"
        cust_id = f"cust:{inc.customer_id or 'unknown'}"
        inc_node_id = f"inc:{inc.incident_ref}"

        nodes[ip_id] = {"id": ip_id, "label": inc.source_ip_demo, "kind": "ip", "severity": inc.severity}
        nodes[dev_id] = {"id": dev_id, "label": inc.device_ref, "kind": "device", "severity": inc.severity}
        nodes[cust_id] = {"id": cust_id, "label": inc.customer_id or "Unknown", "kind": "customer", "severity": "info"}
        nodes[inc_node_id] = {"id": inc_node_id, "label": inc.incident_ref, "kind": "incident", "severity": inc.severity}

        edges.append({"from": ip_id, "to": dev_id, "relation": "originated_from"})
        edges.append({"from": dev_id, "to": cust_id, "relation": "targeted_account"})
        edges.append({"from": cust_id, "to": inc_node_id, "relation": "triggered"})

    failed_logins = [lg for lg in logins if not lg.success]
    new_device_logins = [lg for lg in logins if lg.is_new_device]

    return {
        "simulation_banner": "SIMULATION MODE ACTIVE — Synthetic cyberattack & telemetry events only.",
        "kpis": {
            "total_incidents": len(incidents),
            "critical_or_high": sev_counts.get("critical", 0) + sev_counts.get("high", 0),
            "open_incidents": sum(1 for i in incidents if i.status != "closed"),
            "evidence_items": len(evidence),
            "failed_login_bursts": len(failed_logins),
            "new_device_logins": len(new_device_logins),
        },
        "severity_breakdown": [{"severity": k, "count": v} for k, v in sev_counts.items()],
        "mitre_tactics": [{"tactic": k, "count": v} for k, v in tactic_counts.most_common(8)],
        "ip_reputation": [
            {
                "ip_demo": ip,
                "hit_count": cnt,
                "reputation": "high_risk" if ip.startswith("203.0.113.") else "observed",
                "rfc_note": "RFC 5737 TEST-NET Documentation IP",
            }
            for ip, cnt in ip_counts.most_common(10)
        ],
        "device_fingerprints": [
            {
                "device_id": d.device_id,
                "device_fingerprint": d.device_fingerprint,
                "device_label": d.device_label,
                "os_family": d.os_family,
                "browser_family": d.browser_family,
                "is_trusted": d.is_trusted,
            }
            for d in devices[:15]
        ],
        "geo_anomalies": geo_jumps,
        "attack_topology": {"nodes": list(nodes.values()), "edges": edges},
        "recent_suspicious_logins": [
            {
                "login_id": lg.login_id,
                "username": lg.username_attempted,
                "success": lg.success,
                "failure_reason": lg.failure_reason,
                "ip_demo": lg.ip_demo,
                "location_bucket": lg.location_bucket,
                "device_fingerprint": lg.device_fingerprint,
                "is_new_device": lg.is_new_device,
                "occurred_at": lg.occurred_at.isoformat(),
            }
            for lg in logins[:20]
        ],
    }


@router.get("/incidents")
def list_incidents(
    severity: str | None = None,
    status: str | None = None,
    incident_type: str | None = None,
    _principal: Principal = Depends(require_capability("incident.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(ForensicIncident).order_by(desc(ForensicIncident.detected_at))
    if severity:
        stmt = stmt.where(ForensicIncident.severity == severity)
    if status:
        stmt = stmt.where(ForensicIncident.status == status)
    if incident_type:
        stmt = stmt.where(ForensicIncident.incident_type == incident_type)
    rows = db.execute(stmt.limit(100)).scalars().all()
    return [
        {
            "incident_id": i.incident_id,
            "incident_ref": i.incident_ref,
            "title": i.title,
            "severity": i.severity,
            "incident_type": i.incident_type,
            "status": i.status,
            "customer_id": i.customer_id,
            "related_transaction_id": i.related_transaction_id,
            "source_ip_demo": i.source_ip_demo,
            "device_ref": i.device_ref,
            "geo_origin": i.geo_origin,
            "geo_target": i.geo_target,
            "mitre_tactic": i.mitre_tactic,
            "is_simulation": i.is_simulation,
            "simulation_scenario_id": i.simulation_scenario_id,
            "timeline": i.timeline_json,
            "containment_actions": i.containment_actions_json,
            "report_approved_by": i.report_approved_by,
            "detected_at": i.detected_at.isoformat(),
            "updated_at": i.updated_at.isoformat(),
        }
        for i in rows
    ]


@router.patch("/incidents/{incident_id}")
def update_incident_response(
    incident_id: str,
    payload: IncidentPatchIn,
    request: Request,
    principal: Principal = Depends(require_capability("incident.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = db.get(ForensicIncident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    now_iso = datetime.now(timezone.utc).isoformat()
    inc.status = payload.status
    if payload.severity:
        inc.severity = payload.severity
    inc.assigned_investigator_id = principal.user_id
    inc.updated_at = datetime.now(timezone.utc)

    timeline = list(inc.timeline_json or [])
    timeline.append(
        {
            "ts": now_iso,
            "source": f"investigator:{principal.username}",
            "event": f"Status moved to '{payload.status}'. {payload.timeline_note}".strip(),
        }
    )
    inc.timeline_json = timeline

    if payload.containment_action:
        actions = list(inc.containment_actions_json or [])
        actions.append({"action": payload.containment_action, "actor": principal.username, "at": now_iso})
        inc.containment_actions_json = actions

    if payload.suspend_sim_customer and inc.customer_id:
        cust = db.get(Customer, inc.customer_id)
        if cust:
            cust.status = "frozen_sim"
            # Revoke active sessions for that simulated customer
            if cust.user_id:
                active_sess = db.execute(
                    select(SessionRecord).where(SessionRecord.user_id == cust.user_id, SessionRecord.is_revoked.is_(False))
                ).scalars().all()
                for s in active_sess:
                    s.is_revoked = True
                    s.revoked_reason = f"Contained under incident {inc.incident_ref}"

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="forensics.incident.updated",
        resource_type="incident",
        resource_id=inc.incident_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "inc-patch"),
        metadata={"status": payload.status, "suspend_sim_customer": payload.suspend_sim_customer},
    )
    db.commit()
    return {"incident_id": inc.incident_id, "status": inc.status, "timeline": inc.timeline_json}


@router.post("/incidents/{incident_id}/approve-report")
def approve_incident_report(
    incident_id: str,
    request: Request,
    principal: Principal = Depends(require_capability("incident.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = db.get(ForensicIncident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    inc.report_approved_by = principal.username
    inc.report_approved_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="forensics.report.approved",
        resource_type="incident",
        resource_id=inc.incident_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "inc-approve"),
    )
    db.commit()
    return {"incident_ref": inc.incident_ref, "approved_by": inc.report_approved_by, "approved_at": inc.report_approved_at.isoformat()}


@router.get("/incidents/{incident_id}/report")
def generate_incident_report(
    incident_id: str,
    _principal: Principal = Depends(require_capability("incident.read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inc = db.get(ForensicIncident, incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    cust = db.get(Customer, inc.customer_id) if inc.customer_id else None
    tx = db.get(Transaction, inc.related_transaction_id) if inc.related_transaction_id else None
    sc = (
        db.execute(select(AnomalyScore).where(AnomalyScore.transaction_id == tx.transaction_id).limit(1)).scalar_one_or_none()
        if tx
        else None
    )
    ev_rows = db.execute(select(EvidenceRecord).where(EvidenceRecord.incident_id == inc.incident_id)).scalars().all()

    return {
        "report_type": "SENTINEL BANK Forensic Incident Report (Section 110 Specification)",
        "simulation_disclaimer": "ACADEMIC PROTOTYPE: Synthetic entities and simulated cyber telemetry only.",
        "incident_ref": inc.incident_ref,
        "severity": inc.severity,
        "incident_type": inc.incident_type,
        "status": inc.status,
        "mitre_tactic": inc.mitre_tactic,
        "detected_at": inc.detected_at.isoformat(),
        "affected_synthetic_entity": {
            "customer_code": cust.customer_code if cust else "N/A",
            "account_status": cust.status if cust else "N/A",
            "geo_origin": inc.geo_origin,
            "geo_target": inc.geo_target,
        },
        "linked_transaction": {
            "source_event_id": tx.source_event_id,
            "amount_inr": round(tx.amount_minor / 100.0, 2),
            "channel": tx.channel,
            "combined_risk_score": sc.combined_risk_score if sc else None,
            "reason_codes": sc.reason_codes_json if sc else [],
        }
        if tx
        else None,
        "evidence_manifest": [
            {
                "evidence_ref": e.evidence_ref,
                "sha256_digest": e.sha256_digest,
                "collected_at": e.collected_at.isoformat(),
                "is_verified": e.is_verified,
            }
            for e in ev_rows
        ],
        "timeline": inc.timeline_json,
        "containment_actions": inc.containment_actions_json,
        "recommendations": [
            "Enforce TOTP MFA and revoke anomalous session tokens.",
            "Require customer out-of-band confirmation before clearing high-deviation NEFT/IMPS transfers.",
            "Monitor RFC 5737 test indicator IP blocklist hits across multi-account logins.",
        ],
        "approval": {
            "approved_by": inc.report_approved_by,
            "approved_at": inc.report_approved_at.isoformat() if inc.report_approved_at else None,
            "status": "FINALIZED" if inc.report_approved_by else "DRAFT_REQUIRES_INVESTIGATOR_APPROVAL",
        },
    }


@router.post("/evidence")
def collect_evidence_snapshot(
    payload: EvidenceCollectIn,
    request: Request,
    principal: Principal = Depends(require_capability("evidence.collect")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    req_id = getattr(request.state, "request_id", "ev-collect")

    tx = db.get(Transaction, payload.transaction_id) if payload.transaction_id else None
    inc = db.get(ForensicIncident, payload.incident_id) if payload.incident_id else None
    if not tx and inc and inc.related_transaction_id:
        tx = db.get(Transaction, inc.related_transaction_id)

    ev_ref = next_ref_code(db, EvidenceRecord.evidence_ref, "EV-2026-")
    now = datetime.now(timezone.utc)

    snapshot = {
        "evidence_ref": ev_ref,
        "collected_at_utc": now.isoformat(),
        "collector_id": principal.user_id,
        "collector_username": principal.username,
        "description": payload.description,
        "simulation_disclaimer": "SYNTHETIC ACADEMIC PROTOTYPE RECORD",
        "incident": {
            "incident_ref": inc.incident_ref,
            "severity": inc.severity,
            "source_ip_demo": inc.source_ip_demo,
            "device_ref": inc.device_ref,
        }
        if inc
        else None,
        "transaction": tx.raw_event_json if tx else None,
    }
    raw_bytes = json.dumps(snapshot, indent=2, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()
    filename = f"{ev_ref}-{uuid.uuid4().hex[:8]}.json"
    (settings.evidence_dir_path / filename).write_bytes(raw_bytes)

    ev = EvidenceRecord(
        evidence_ref=ev_ref,
        incident_id=payload.incident_id,
        case_id=payload.case_id,
        source_event_id=tx.source_event_id if tx else (inc.incident_ref if inc else ev_ref),
        collector_id=principal.user_id,
        collected_at=now,
        media_type="application/json",
        storage_ref=filename,
        sha256_digest=digest,
        description=payload.description,
        is_verified=True,
    )
    db.add(ev)
    db.flush()

    db.add(
        CustodyEvent(
            evidence_id=ev.evidence_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="collected",
            request_id=req_id,
            notes=payload.description,
        )
    )
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="forensics.evidence.collected",
        resource_type="evidence",
        resource_id=ev.evidence_id,
        outcome="success",
        request_id=req_id,
        metadata={"evidence_ref": ev_ref, "sha256": digest},
    )
    db.commit()
    return {"evidence_id": ev.evidence_id, "evidence_ref": ev_ref, "sha256_digest": digest}


@router.get("/evidence")
def list_evidence(
    _principal: Principal = Depends(require_capability("evidence.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(select(EvidenceRecord).order_by(desc(EvidenceRecord.collected_at))).scalars().all()
    out = []
    for e in rows:
        custody = (
            db.execute(
                select(CustodyEvent).where(CustodyEvent.evidence_id == e.evidence_id).order_by(CustodyEvent.occurred_at.asc())
            )
            .scalars()
            .all()
        )
        out.append(
            {
                "evidence_id": e.evidence_id,
                "evidence_ref": e.evidence_ref,
                "incident_id": e.incident_id,
                "case_id": e.case_id,
                "source_event_id": e.source_event_id,
                "collected_at": e.collected_at.isoformat(),
                "media_type": e.media_type,
                "sha256_digest": e.sha256_digest,
                "description": e.description,
                "is_verified": e.is_verified,
                "custody_chain": [
                    {
                        "custody_id": c.custody_id,
                        "actor_id": c.actor_id,
                        "actor_role": c.actor_role,
                        "action": c.action,
                        "request_id": c.request_id,
                        "notes": c.notes,
                        "occurred_at": c.occurred_at.isoformat(),
                    }
                    for c in custody
                ],
            }
        )
    return out


@router.get("/evidence/{evidence_id}/verify")
def verify_evidence_hash(
    evidence_id: str,
    request: Request,
    principal: Principal = Depends(require_capability("evidence.read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ev = db.get(EvidenceRecord, evidence_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence record not found")

    path = _safe_vault_path(ev.storage_ref)
    if not path.exists():
        ev.is_verified = False
        db.commit()
        raise HTTPException(status_code=500, detail="Stored evidence artifact file missing from vault")

    recomputed = hashlib.sha256(path.read_bytes()).hexdigest()
    matches = recomputed == ev.sha256_digest
    ev.is_verified = matches

    db.add(
        CustodyEvent(
            evidence_id=ev.evidence_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="hash_verified",
            request_id=getattr(request.state, "request_id", "ev-verify"),
            notes=f"SHA-256 verification {'PASSED' if matches else 'MISMATCH'}",
        )
    )
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="forensics.evidence.verified",
        resource_type="evidence",
        resource_id=ev.evidence_id,
        outcome="success" if matches else "integrity_failure",
        request_id=getattr(request.state, "request_id", "ev-verify"),
        metadata={"matches": matches, "sha256": recomputed},
    )
    db.commit()
    return {
        "evidence_id": ev.evidence_id,
        "evidence_ref": ev.evidence_ref,
        "expected_sha256": ev.sha256_digest,
        "computed_sha256": recomputed,
        "integrity_verified": matches,
    }


@router.get("/evidence/{evidence_id}/download")
def download_evidence_bundle(
    evidence_id: str,
    request: Request,
    principal: Principal = Depends(require_capability("evidence.export")),
    db: Session = Depends(get_db),
) -> Response:
    ev = db.get(EvidenceRecord, evidence_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence record not found")

    path = _safe_vault_path(ev.storage_ref)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Evidence artifact missing")

    raw_bytes = path.read_bytes()
    recomputed = hashlib.sha256(raw_bytes).hexdigest()
    if recomputed != ev.sha256_digest:
        raise HTTPException(status_code=409, detail="Evidence integrity mismatch on export")

    req_id = getattr(request.state, "request_id", "ev-export")
    db.add(
        CustodyEvent(
            evidence_id=ev.evidence_id,
            actor_id=principal.user_id,
            actor_role=principal.role,
            action="exported",
            request_id=req_id,
            notes=f"Exported with SHA-256 manifest verified by {principal.username}",
        )
    )
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="forensics.evidence.exported",
        resource_type="evidence",
        resource_id=ev.evidence_id,
        outcome="success",
        request_id=req_id,
    )
    db.commit()

    bundle = {
        "manifest": {
            "evidence_ref": ev.evidence_ref,
            "sha256_digest": ev.sha256_digest,
            "exported_by": principal.username,
            "exported_at_utc": datetime.now(timezone.utc).isoformat(),
            "integrity_verified": True,
        },
        "artifact": json.loads(raw_bytes.decode("utf-8")),
    }
    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{ev.evidence_ref}-custody-bundle.json"'},
    )


@router.get("/audit-verify")
def verify_immutable_audit_chain(
    _principal: Principal = Depends(require_capability("audit.verify")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return verify_audit_chain(db)


@router.post("/simulate")
async def run_threat_simulation_scenario(
    payload: SimulateScenarioIn,
    request: Request,
    principal: Principal = Depends(require_capability("simulation.run")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Safely replay deterministic synthetic cyberattack scenarios strictly inside the local demo."""
    cust = db.get(Customer, payload.target_customer_id)
    if not cust:
        raise HTTPException(status_code=404, detail="Target synthetic customer not found")
    acc = db.execute(select(Account).where(Account.customer_id == cust.customer_id).limit(1)).scalar_one_or_none()
    if not acc:
        raise HTTPException(status_code=404, detail="Target synthetic account not found")

    sim_id = f"SIM-RUN-{uuid.uuid4().hex[:8].upper()}"
    now = datetime.now(timezone.utc)
    req_id = getattr(request.state, "request_id", "sim-run")
    emitted_events: list[dict[str, Any]] = []

    if payload.scenario_id == "credential_stuffing":
        for i in range(5):
            db.add(
                LoginActivity(
                    user_id=cust.user_id,
                    username_attempted="customer",
                    success=i == 4,
                    failure_reason=None if i == 4 else "Credential stuffing simulation mismatch",
                    ip_demo="203.0.113.88",
                    location_bucket="SIM-FOREIGN-EU",
                    device_fingerprint=f"fp-sim-bot-{sim_id}",
                    is_new_device=True,
                    is_simulation=True,
                    occurred_at=now - timedelta(seconds=(5 - i) * 18),
                )
            )
        res = await ingest_and_score_transaction(
            db,
            account=acc,
            customer=cust,
            amount_minor=7_200_000,  # ₹72,000
            currency="INR",
            transaction_type="debit",
            channel="WEB_BANKING",
            category="peer_transfer",
            counterparty_ref_masked=f"EXT-SIM-MULE-{sim_id[:4]}",
            occurred_at=now,
            location_bucket="SIM-FOREIGN-EU",
            device_id=f"sim-bot-{sim_id}",
            source_ip_demo="203.0.113.88",
            source_event_id=f"{sim_id}-TX-1",
            actor_id=principal.user_id,
            actor_role=principal.role,
            request_id=req_id,
            is_simulation=True,
            force_incident_type="credential_stuffing",
            simulation_scenario_id=sim_id,
        )
        emitted_events.append(res)

    elif payload.scenario_id == "burst_velocity":
        for i in range(4):
            res = await ingest_and_score_transaction(
                db,
                account=acc,
                customer=cust,
                amount_minor=(1_800_000 + i * 250_000),
                currency="INR",
                transaction_type="debit",
                channel="IMPS",
                category="peer_transfer",
                counterparty_ref_masked=f"RAPID-MULE-{i + 1}",
                occurred_at=now + timedelta(seconds=i * 25),
                location_bucket=cust.home_region,
                device_id=f"sim-script-{sim_id}",
                source_ip_demo="203.0.113.142",
                source_event_id=f"{sim_id}-BURST-{i + 1}",
                actor_id=principal.user_id,
                actor_role=principal.role,
                request_id=req_id,
                is_simulation=True,
                force_incident_type="velocity_attack",
                simulation_scenario_id=sim_id,
            )
            emitted_events.append(res)

    elif payload.scenario_id == "impossible_travel":
        res = await ingest_and_score_transaction(
            db,
            account=acc,
            customer=cust,
            amount_minor=5_400_000,  # ₹54,000
            currency="INR",
            transaction_type="debit",
            channel="CARD_ECOM",
            category="retail",
            counterparty_ref_masked="SIM-FOREIGN-MERCH",
            occurred_at=now,
            location_bucket="SIM-FOREIGN-US",
            device_id=f"sim-vpn-{sim_id}",
            source_ip_demo="203.0.113.199",
            source_event_id=f"{sim_id}-TRAVEL-1",
            actor_id=principal.user_id,
            actor_role=principal.role,
            request_id=req_id,
            is_simulation=True,
            force_incident_type="impossible_travel",
            simulation_scenario_id=sim_id,
        )
        emitted_events.append(res)

    elif payload.scenario_id == "phishing_transfer":
        res = await ingest_and_score_transaction(
            db,
            account=acc,
            customer=cust,
            amount_minor=6_500_000,  # ₹65,000
            currency="INR",
            transaction_type="debit",
            channel="WEB_BANKING",
            category="peer_transfer",
            counterparty_ref_masked="PHISH-LURE-EXIT",
            occurred_at=now,
            location_bucket="IN-DL",
            device_id=f"sim-phish-browser-{sim_id}",
            source_ip_demo="198.51.100.241",
            source_event_id=f"{sim_id}-PHISH-1",
            actor_id=principal.user_id,
            actor_role=principal.role,
            request_id=req_id,
            is_simulation=True,
            force_incident_type="phishing",
            simulation_scenario_id=sim_id,
        )
        emitted_events.append(res)

    else:  # account_takeover
        res = await ingest_and_score_transaction(
            db,
            account=acc,
            customer=cust,
            amount_minor=9_500_000,  # ₹95,000
            currency="INR",
            transaction_type="debit",
            channel="NEFT",
            category="peer_transfer",
            counterparty_ref_masked="ATO-NEW-BENEFICIARY",
            occurred_at=now.replace(hour=2, minute=15),
            location_bucket="SIM-FOREIGN-EU",
            device_id=f"sim-ato-device-{sim_id}",
            source_ip_demo="203.0.113.88",
            source_event_id=f"{sim_id}-ATO-1",
            actor_id=principal.user_id,
            actor_role=principal.role,
            request_id=req_id,
            is_simulation=True,
            force_incident_type="account_takeover",
            simulation_scenario_id=sim_id,
        )
        emitted_events.append(res)

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="forensics.simulation.executed",
        resource_type="simulation",
        resource_id=sim_id,
        outcome="success",
        request_id=req_id,
        metadata={"scenario_id": payload.scenario_id, "emitted_count": len(emitted_events)},
    )
    db.commit()

    await event_bus.publish(
        channel="forensics.incidents",
        event_type="simulation.completed",
        target_roles=["forensics", "admin", "analyst"],
        payload={"simulation_id": sim_id, "scenario_id": payload.scenario_id, "emitted_count": len(emitted_events)},
        is_simulation=True,
    )

    return {
        "simulation_id": sim_id,
        "scenario_id": payload.scenario_id,
        "simulation_label": "SIMULATION - SAFE LOCAL DEMO TELEMETRY",
        "started_at": now.isoformat(),
        "emitted_count": len(emitted_events),
        "results": emitted_events,
    }


@router.post("/simulate/reset")
def reset_disposable_simulation_data(
    request: Request,
    principal: Principal = Depends(require_capability("simulation.run")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Remove only disposable simulation runs tagged SIM-RUN-* without erasing core seeded baseline data."""
    sim_incidents = (
        db.execute(select(ForensicIncident).where(ForensicIncident.simulation_scenario_id.like("SIM-RUN-%")))
        .scalars()
        .all()
    )
    removed_incidents = len(sim_incidents)
    for inc in sim_incidents:
        db.delete(inc)

    sim_txs = db.execute(select(Transaction).where(Transaction.source_event_id.like("SIM-RUN-%"))).scalars().all()
    removed_txs = len(sim_txs)
    for tx in sim_txs:
        db.delete(tx)

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="forensics.simulation.reset",
        resource_type="simulation",
        resource_id="SIM-RUN-*",
        outcome="success",
        request_id=getattr(request.state, "request_id", "sim-reset"),
        metadata={"removed_incidents": removed_incidents, "removed_txs": removed_txs},
    )
    db.commit()
    return {"removed_incidents": removed_incidents, "removed_transactions": removed_txs}
