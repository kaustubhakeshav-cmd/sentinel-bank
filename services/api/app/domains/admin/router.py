"""Bank Admin Command Centre endpoints: executive telemetry, RBAC, sessions, health, models, audit, and safe controls."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select, text
from sqlalchemy.orm import Session

from app.core.deps import require_capability
from app.core.rbac import Principal, ROLE_CAPABILITIES
from app.core.security import hash_password
from app.db.audit import record_audit_event
from app.db.models import (
    Alert,
    AnomalyScore,
    AuditEvent,
    Case,
    Customer,
    ForensicIncident,
    LoginActivity,
    ModelVersionRecord,
    NotificationPreference,
    RolePermission,
    SessionRecord,
    SystemSetting,
    Transaction,
    User,
    UserRole,
)
from app.db.session import get_db
from app.domains.detection.scoring import scoring_service
from app.domains.ws.bus import event_bus

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

# Shared API request telemetry tracker updated by FastAPI middleware
API_METRICS = {
    "total_requests": 0,
    "error_4xx": 0,
    "error_5xx": 0,
    "latencies_ms": [],
}


class UserCreateIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=180)
    full_name: str = Field(min_length=2, max_length=120)
    role: str = Field(pattern="^(admin|analyst|customer|forensics)$")
    password: str = Field(min_length=10, max_length=120)


class RoleChangeIn(BaseModel):
    role: str = Field(pattern="^(admin|analyst|customer|forensics)$")
    reason: str = Field(min_length=3, max_length=300)


class UserStatusIn(BaseModel):
    is_active: bool
    reason: str = Field(min_length=3, max_length=300)


class RbacMatrixUpdateIn(BaseModel):
    role_name: str = Field(pattern="^(admin|analyst|customer|forensics)$")
    capabilities: list[str]
    reason: str = Field(min_length=3, max_length=300)


class SettingsUpdateIn(BaseModel):
    escalation_policy: dict[str, Any] | None = None
    mfa_policy: dict[str, Any] | None = None
    emergency_controls: dict[str, Any] | None = None
    reason: str = Field(min_length=3, max_length=300)


class IpToggleIn(BaseModel):
    ip_demo: str = Field(min_length=3, max_length=64)
    blocked: bool


class CustomerStatusIn(BaseModel):
    status: str = Field(pattern="^(active|protected_review|frozen_sim)$")
    reason: str = Field(min_length=3, max_length=300)


@router.get("/overview")
def get_admin_overview(
    window: str = Query(default="24h", pattern="^(1h|24h|7d|30d)$"),
    _principal: Principal = Depends(require_capability("system.health")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    delta_map = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
    since = now - delta_map[window]

    txs = db.execute(select(Transaction).where(Transaction.occurred_at >= since).order_by(Transaction.occurred_at.asc())).scalars().all()
    all_txs_count = db.execute(select(func.count(Transaction.transaction_id))).scalar_one()
    unique_cust_count = db.execute(select(func.count(func.distinct(Transaction.customer_id)))).scalar_one()
    alerts_open = db.execute(select(func.count(Alert.alert_id)).where(Alert.status.in_(["open", "assigned", "under_review"]))).scalar_one()
    confirmed_incidents = db.execute(select(func.count(ForensicIncident.incident_id))).scalar_one()
    active_sessions = db.execute(select(func.count(SessionRecord.session_id)).where(SessionRecord.is_revoked.is_(False))).scalar_one()
    failed_logins = db.execute(select(func.count(LoginActivity.login_id)).where(LoginActivity.success.is_(False))).scalar_one()

    # Risk distribution across scored transactions
    scores = db.execute(select(AnomalyScore)).scalars().all()
    risk_counts = Counter(s.risk_band for s in scores)

    # Volume time buckets for chart
    vol_by_day: dict[str, dict[str, Any]] = {}
    for t in txs:
        key = t.occurred_at.strftime("%Y-%m-%d %H:00") if window in ("1h", "24h") else t.occurred_at.strftime("%Y-%m-%d")
        if key not in vol_by_day:
            vol_by_day[key] = {"bucket": key, "count": 0, "volume_inr": 0.0}
        vol_by_day[key]["count"] += 1
        vol_by_day[key]["volume_inr"] = round(vol_by_day[key]["volume_inr"] + t.amount_minor / 100.0, 2)

    # Real DB health check
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    lats = sorted(API_METRICS["latencies_ms"][-200:])
    p50 = round(lats[len(lats) // 2], 2) if lats else 0.0
    p95 = round(lats[int(len(lats) * 0.95)], 2) if lats else 0.0

    return {
        "window": window,
        "timezone": "UTC",
        "freshness_timestamp": now.isoformat(),
        "kpis": {
            "total_transactions": int(all_txs_count),
            "window_transactions": len(txs),
            "window_volume_inr": round(sum(t.amount_minor for t in txs) / 100.0, 2),
            "unique_customers_transacting": int(unique_cust_count),
            "flagged_alerts_open": int(alerts_open),
            "confirmed_or_active_incidents": int(confirmed_incidents),
            "active_sessions": int(active_sessions),
            "failed_logins_recorded": int(failed_logins),
        },
        "risk_distribution": [
            {"band": b, "count": risk_counts.get(b, 0)}
            for b in ["low", "medium", "high", "insufficient_data", "scoring_unavailable"]
        ],
        "volume_series": list(vol_by_day.values())[-24:],
        "system_health": {
            "api_status": "healthy",
            "database_ready": db_ok,
            "ml_model_loaded": scoring_service.loaded,
            "active_model_version": scoring_service.active_version,
            "websocket_clients": event_bus.client_count(),
            "worker_mode": "inline_async_monolith",
            "api_telemetry": {
                "total_requests": API_METRICS["total_requests"],
                "error_4xx": API_METRICS["error_4xx"],
                "error_5xx": API_METRICS["error_5xx"],
                "p50_latency_ms": p50,
                "p95_latency_ms": p95,
            },
            "database_tables": {
                "users": db.execute(select(func.count(User.user_id))).scalar_one(),
                "transactions": int(all_txs_count),
                "alerts": db.execute(select(func.count(Alert.alert_id))).scalar_one(),
                "cases": db.execute(select(func.count(Case.case_id))).scalar_one(),
                "audit_events": db.execute(select(func.count(AuditEvent.audit_id))).scalar_one(),
            },
        },
    }


@router.get("/users")
def list_users(_principal: Principal = Depends(require_capability("user.read")), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    users = db.execute(select(User).order_by(User.created_at.asc())).scalars().all()
    return [
        {
            "user_id": u.user_id,
            "username": u.username,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.primary_role,
            "is_active": u.is_active,
            "mfa_enabled": u.mfa_enabled,
            "failed_login_attempts": u.failed_login_attempts,
            "created_at": u.created_at.isoformat(),
        }
        for u in users
    ]


@router.post("/users")
def create_user(
    payload: UserCreateIn,
    request: Request,
    principal: Principal = Depends(require_capability("user.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    exists = db.execute(
        select(User).where((User.username == payload.username) | (User.email == payload.email))
    ).scalar_one_or_none()
    if exists:
        raise HTTPException(status_code=409, detail="Username or email already exists")

    u = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        primary_role=payload.role,
        is_active=True,
    )
    db.add(u)
    db.flush()
    db.add(UserRole(user_id=u.user_id, role_name=payload.role))
    db.add(NotificationPreference(user_id=u.user_id))
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.user.created",
        resource_type="user",
        resource_id=u.user_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-user-create"),
        metadata={"username": u.username, "role": u.primary_role},
    )
    db.commit()
    return {"user_id": u.user_id, "username": u.username, "role": u.primary_role}


@router.patch("/users/{user_id}/role")
def update_user_role(
    user_id: str,
    payload: RoleChangeIn,
    request: Request,
    principal: Principal = Depends(require_capability("role.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if user.primary_role == "admin" and payload.role != "admin":
        active_admins = db.execute(
            select(func.count(User.user_id)).where(User.primary_role == "admin", User.is_active.is_(True))
        ).scalar_one()
        if active_admins <= 1:
            raise HTTPException(status_code=400, detail="Cannot demote the final active administrator")

    prev_role = user.primary_role
    user.primary_role = payload.role
    # Revoke active sessions when privilege changes (Section 34 & 35)
    sessions = db.execute(select(SessionRecord).where(SessionRecord.user_id == user_id, SessionRecord.is_revoked.is_(False))).scalars().all()
    for s in sessions:
        s.is_revoked = True
        s.revoked_reason = f"Role changed from {prev_role} to {payload.role}"

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.user.role_changed",
        resource_type="user",
        resource_id=user.user_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-role"),
        metadata={"before_role": prev_role, "after_role": payload.role, "reason": payload.reason},
    )
    db.commit()
    return {"user_id": user.user_id, "role": user.primary_role}


@router.patch("/users/{user_id}/status")
def update_user_status(
    user_id: str,
    payload: UserStatusIn,
    request: Request,
    principal: Principal = Depends(require_capability("user.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.primary_role == "admin" and not payload.is_active:
        active_admins = db.execute(
            select(func.count(User.user_id)).where(User.primary_role == "admin", User.is_active.is_(True))
        ).scalar_one()
        if active_admins <= 1:
            raise HTTPException(status_code=400, detail="Cannot disable the final active administrator")

    user.is_active = payload.is_active
    if not payload.is_active:
        sessions = db.execute(select(SessionRecord).where(SessionRecord.user_id == user_id, SessionRecord.is_revoked.is_(False))).scalars().all()
        for s in sessions:
            s.is_revoked = True
            s.revoked_reason = f"Account disabled: {payload.reason}"

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.user.status_changed",
        resource_type="user",
        resource_id=user.user_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-user-status"),
        metadata={"is_active": payload.is_active, "reason": payload.reason},
    )
    db.commit()
    return {"user_id": user.user_id, "is_active": user.is_active}


@router.get("/rbac-matrix")
def get_rbac_matrix(_principal: Principal = Depends(require_capability("role.manage")), db: Session = Depends(get_db)) -> dict[str, Any]:
    rows = db.execute(select(RolePermission)).scalars().all()
    matrix: dict[str, list[str]] = {r: [] for r in ROLE_CAPABILITIES}
    for row in rows:
        matrix.setdefault(row.role_name, []).append(row.perm_code)
    all_caps = sorted({c for caps in ROLE_CAPABILITIES.values() for c in caps})
    return {"matrix": {k: sorted(v) for k, v in matrix.items()}, "all_capabilities": all_caps}


@router.put("/rbac-matrix")
def update_rbac_matrix(
    payload: RbacMatrixUpdateIn,
    request: Request,
    principal: Principal = Depends(require_capability("role.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    # Prevent locking admin out of role/user/system management
    if payload.role_name == "admin":
        required = {"role.manage", "user.manage", "user.read", "system.health", "system.configure"}
        if not required.issubset(set(payload.capabilities)):
            raise HTTPException(status_code=400, detail="Admin must retain core governance capabilities")

    old_rows = db.execute(select(RolePermission).where(RolePermission.role_name == payload.role_name)).scalars().all()
    old_caps = sorted(r.perm_code for r in old_rows)
    for r in old_rows:
        db.delete(r)
    db.flush()

    valid_caps = {c for caps in ROLE_CAPABILITIES.values() for c in caps}
    new_caps = sorted(set(payload.capabilities) & valid_caps)
    for cap in new_caps:
        db.add(RolePermission(role_name=payload.role_name, perm_code=cap))

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.rbac.updated",
        resource_type="role",
        resource_id=payload.role_name,
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-rbac"),
        metadata={"before": old_caps, "after": new_caps, "reason": payload.reason},
    )
    db.commit()
    return {"role_name": payload.role_name, "capabilities": new_caps}


@router.get("/sessions")
def list_all_active_sessions(
    _principal: Principal = Depends(require_capability("session.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(select(SessionRecord).order_by(desc(SessionRecord.created_at)).limit(100)).scalars().all()
    out = []
    for s in rows:
        u = db.get(User, s.user_id)
        out.append(
            {
                "session_id": s.session_id,
                "user_id": s.user_id,
                "username": u.username if u else "unknown",
                "role": u.primary_role if u else "unknown",
                "device_label": s.device_label,
                "ip_masked": s.ip_masked,
                "location_bucket": s.location_bucket,
                "mfa_verified": s.mfa_verified,
                "is_revoked": s.is_revoked,
                "revoked_reason": s.revoked_reason,
                "created_at": s.created_at.isoformat(),
                "last_seen_at": s.last_seen_at.isoformat(),
            }
        )
    return out


@router.delete("/sessions/{session_id}")
def admin_revoke_session(
    session_id: str,
    request: Request,
    principal: Principal = Depends(require_capability("session.revoke")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    s = db.get(SessionRecord, session_id)
    if not s:
        raise HTTPException(status_code=404, detail="Session not found")
    s.is_revoked = True
    s.revoked_reason = f"Revoked by admin ({principal.username})"
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.session.revoked",
        resource_type="session",
        resource_id=session_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-revoke-sess"),
        metadata={"target_user_id": s.user_id},
    )
    db.commit()
    return {"status": "revoked", "session_id": session_id}


@router.get("/logins")
def list_login_activity(
    only_failed: bool = False,
    _principal: Principal = Depends(require_capability("user.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(LoginActivity).order_by(desc(LoginActivity.occurred_at))
    if only_failed:
        stmt = stmt.where(LoginActivity.success.is_(False))
    rows = db.execute(stmt.limit(100)).scalars().all()
    return [
        {
            "login_id": r.login_id,
            "username_attempted": r.username_attempted,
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


@router.get("/suspicious-ips")
def get_suspicious_ips(
    _principal: Principal = Depends(require_capability("system.health")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    row = db.get(SystemSetting, "suspicious_ips")
    return row.value_json if row else []


@router.post("/suspicious-ips/toggle")
def toggle_suspicious_ip(
    payload: IpToggleIn,
    request: Request,
    principal: Principal = Depends(require_capability("system.configure")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    row = db.get(SystemSetting, "suspicious_ips")
    items = list(row.value_json) if row else []
    found = False
    for item in items:
        if item["ip_demo"] == payload.ip_demo:
            item["blocked"] = payload.blocked
            found = True
    if not found:
        items.append({"ip_demo": payload.ip_demo, "reputation": "flagged", "tag": "Admin Watchlist", "blocked": payload.blocked})
    if row:
        row.value_json = items
        row.updated_by = principal.username
        row.updated_at = datetime.now(timezone.utc)
    else:
        db.add(SystemSetting(key="suspicious_ips", value_json=items, updated_by=principal.username))

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.suspicious_ip.toggled",
        resource_type="ip_watchlist",
        resource_id=payload.ip_demo,
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-ip"),
        metadata={"blocked": payload.blocked},
    )
    db.commit()
    return items


@router.get("/models")
def get_model_status(
    _principal: Principal = Depends(require_capability("model.read")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    versions = db.execute(select(ModelVersionRecord)).scalars().all()
    return {
        "loaded": scoring_service.loaded,
        "load_error": scoring_service.load_error,
        "active_version": scoring_service.active_version,
        "metadata": scoring_service.metadata,
        "model_card": scoring_service.model_card,
        "evaluation": scoring_service.evaluation,
        "registry_records": [
            {
                "model_version": v.model_version,
                "algorithm": v.algorithm,
                "feature_schema_version": v.feature_schema_version,
                "checksum_sha256": v.checksum_sha256,
                "status": v.status,
                "deployed_at": v.deployed_at.isoformat(),
            }
            for v in versions
        ],
    }


@router.post("/models/reload")
def reload_model_artifacts(
    request: Request,
    principal: Principal = Depends(require_capability("model.deploy")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    scoring_service.load_models()
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.model.reloaded",
        resource_type="model",
        resource_id=scoring_service.active_version,
        outcome="success" if scoring_service.loaded else "error",
        request_id=getattr(request.state, "request_id", "model-reload"),
    )
    db.commit()
    return {"loaded": scoring_service.loaded, "active_version": scoring_service.active_version, "error": scoring_service.load_error}


@router.get("/settings")
def get_platform_settings(
    _principal: Principal = Depends(require_capability("system.health")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    out = {}
    for key in ("escalation_policy", "mfa_policy", "emergency_controls"):
        row = db.get(SystemSetting, key)
        out[key] = row.value_json if row else {}
    return out


@router.put("/settings")
def update_platform_settings(
    payload: SettingsUpdateIn,
    request: Request,
    principal: Principal = Depends(require_capability("system.configure")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    for key, val in (
        ("escalation_policy", payload.escalation_policy),
        ("mfa_policy", payload.mfa_policy),
        ("emergency_controls", payload.emergency_controls),
    ):
        if val is None:
            continue
        row = db.get(SystemSetting, key)
        if row:
            row.value_json = val
            row.updated_by = principal.username
            row.updated_at = datetime.now(timezone.utc)
        else:
            db.add(SystemSetting(key=key, value_json=val, updated_by=principal.username))

    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.settings.updated",
        resource_type="system_settings",
        resource_id="platform",
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-settings"),
        metadata={"reason": payload.reason},
    )
    db.commit()
    return get_platform_settings(principal, db)


@router.get("/audit")
def search_audit_logs(
    action: str | None = None,
    actor_role: str | None = None,
    limit: int = Query(default=60, ge=1, le=200),
    _principal: Principal = Depends(require_capability("audit.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(AuditEvent).order_by(desc(AuditEvent.seq_no))
    if action:
        stmt = stmt.where(AuditEvent.action.ilike(f"%{action.strip()}%"))
    if actor_role:
        stmt = stmt.where(AuditEvent.actor_role == actor_role)
    rows = db.execute(stmt.limit(limit)).scalars().all()
    return [
        {
            "audit_id": e.audit_id,
            "seq_no": e.seq_no,
            "actor_id": e.actor_id,
            "actor_role": e.actor_role,
            "action": e.action,
            "resource_type": e.resource_type,
            "resource_id": e.resource_id,
            "outcome": e.outcome,
            "request_id": e.request_id,
            "source_ip_masked": e.source_ip_masked,
            "metadata": e.metadata_json,
            "entry_hash": e.entry_hash[:16] + "...",
            "occurred_at": e.occurred_at.isoformat(),
        }
        for e in rows
    ]


@router.get("/customers")
def list_customers(
    _principal: Principal = Depends(require_capability("user.read")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.execute(select(Customer).order_by(Customer.created_at.asc())).scalars().all()
    return [
        {
            "customer_id": c.customer_id,
            "customer_code": c.customer_code,
            "full_name": c.full_name,
            "home_region": c.home_region,
            "status": c.status,
            "daily_limit_inr": round(c.daily_limit_minor / 100.0, 2),
        }
        for c in rows
    ]


@router.patch("/customers/{customer_id}/status")
def update_customer_status(
    customer_id: str,
    payload: CustomerStatusIn,
    request: Request,
    principal: Principal = Depends(require_capability("user.manage")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cust = db.get(Customer, customer_id)
    if not cust:
        raise HTTPException(status_code=404, detail="Customer not found")
    prev = cust.status
    cust.status = payload.status
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="admin.customer.status_changed",
        resource_type="customer",
        resource_id=customer_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "admin-cust-status"),
        metadata={"before": prev, "after": payload.status, "reason": payload.reason},
    )
    db.commit()
    return {"customer_id": cust.customer_id, "status": cust.status}
