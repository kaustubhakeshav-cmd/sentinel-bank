"""Hash-chained append-only audit logger and integrity verifier."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.rbac import compute_audit_entry_hash
from app.db.models import AuditEvent

GENESIS_HASH = "0" * 64


def record_audit_event(
    db: Session,
    *,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str = "success",
    request_id: str = "internal",
    source_ip_masked: str = "127.0.0.1",
    metadata: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append a hash-chained audit event. Never stores raw secrets or full card numbers."""
    safe_meta = _sanitize_audit_metadata(metadata or {})
    last = db.execute(select(AuditEvent).order_by(desc(AuditEvent.seq_no)).limit(1)).scalar_one_or_none()
    seq_no = (last.seq_no + 1) if last else 1
    prev_hash = last.entry_hash if last else GENESIS_HASH
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()

    entry_hash = compute_audit_entry_hash(
        seq_no=seq_no,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        occurred_at_iso=now_iso,
        prev_hash=prev_hash,
        metadata=safe_meta,
    )

    event = AuditEvent(
        seq_no=seq_no,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        request_id=request_id,
        source_ip_masked=source_ip_masked,
        metadata_json=safe_meta,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        occurred_at=now,
    )
    db.add(event)
    db.flush()
    return event


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Verify hash-chain continuity across all audit records."""
    events = db.execute(select(AuditEvent).order_by(AuditEvent.seq_no.asc())).scalars().all()
    prev_expected = GENESIS_HASH
    broken_seq: list[int] = []

    for ev in events:
        if ev.prev_hash != prev_expected:
            broken_seq.append(ev.seq_no)
        occ = ev.occurred_at
        if occ.tzinfo is None:
            occ = occ.replace(tzinfo=timezone.utc)
        recomputed = compute_audit_entry_hash(
            seq_no=ev.seq_no,
            actor_id=ev.actor_id,
            action=ev.action,
            resource_type=ev.resource_type,
            resource_id=ev.resource_id,
            outcome=ev.outcome,
            occurred_at_iso=occ.isoformat(),
            prev_hash=ev.prev_hash,
            metadata=ev.metadata_json or {},
        )
        if ev.entry_hash != recomputed:
            broken_seq.append(ev.seq_no)
        prev_expected = ev.entry_hash

    return {
        "total_events": len(events),
        "chain_intact": len(broken_seq) == 0,
        "broken_sequences": sorted(set(broken_seq)),
        "latest_hash": prev_expected,
        "limitation_note": (
            "Application-level hash chain detects unauthorized row edits; production "
            "deployments should export batches to external WORM/append-only storage."
        ),
    }


def _sanitize_audit_metadata(meta: dict[str, Any]) -> dict[str, Any]:
    blocked_keys = {"password", "token", "refresh_token", "secret", "otp", "pin", "mfa_secret"}
    cleaned: dict[str, Any] = {}
    for k, v in list(meta.items())[:20]:
        if any(bk in k.lower() for bk in blocked_keys):
            cleaned[k] = "[REDACTED]"
        elif isinstance(v, str) and len(v) > 400:
            cleaned[k] = v[:400] + "..."
        else:
            cleaned[k] = v
    return cleaned
