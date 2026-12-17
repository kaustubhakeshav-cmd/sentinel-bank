"""Transaction ingestion, CSV preview/import, search, filtering, and FOREN.pptx walkthrough endpoints."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
from typing import Any
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.deps import get_current_principal, require_capability
from app.core.rbac import Principal
from app.db.models import Account, Alert, AnomalyScore, Customer, Transaction
from app.db.session import get_db
from app.domains.transactions.service import ingest_and_score_transaction
from sentinel_ml.datasets import generate_foren_pptx_walkthrough

router = APIRouter(prefix="/api/v1/transactions", tags=["transactions"])


class TransactionIngestIn(BaseModel):
    customer_id: str | None = None
    account_id: str | None = None
    amount_inr: float = Field(gt=0, le=100_000_000)
    currency: str = Field(default="INR", min_length=3, max_length=3)
    transaction_type: str = Field(default="debit", max_length=32)
    channel: str = Field(default="UPI", max_length=32)
    category: str = Field(default="peer_transfer", max_length=48)
    counterparty_ref_masked: str = Field(default="EXT-SIM-001", max_length=64)
    occurred_at: datetime | None = None
    location_bucket: str | None = Field(default="IN-MH", max_length=64)
    device_id: str | None = Field(default=None, max_length=64)
    source_ip_demo: str | None = Field(default="198.51.100.40", max_length=64)
    source_event_id: str | None = Field(default=None, max_length=120)


@router.post("/ingest", status_code=status.HTTP_202_ACCEPTED)
async def ingest_transaction(
    payload: TransactionIngestIn,
    request: Request,
    principal: Principal = Depends(require_capability("transaction.ingest")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.account_id:
        account = db.get(Account, payload.account_id)
    elif payload.customer_id:
        account = db.execute(select(Account).where(Account.customer_id == payload.customer_id).limit(1)).scalar_one_or_none()
    else:
        account = db.execute(select(Account).where(Account.customer_id == "cust-ananya-001")).scalar_one_or_none()

    if not account:
        raise HTTPException(status_code=404, detail="Target synthetic account not found")
    customer = db.get(Customer, account.customer_id)
    if not customer:
        raise HTTPException(status_code=404, detail="Target synthetic customer not found")

    event_id = payload.source_event_id or f"ING-{uuid.uuid4().hex[:12]}"
    return await ingest_and_score_transaction(
        db,
        account=account,
        customer=customer,
        amount_minor=int(round(payload.amount_inr * 100)),
        currency=payload.currency,
        transaction_type=payload.transaction_type,
        channel=payload.channel,
        category=payload.category,
        counterparty_ref_masked=payload.counterparty_ref_masked,
        occurred_at=payload.occurred_at,
        location_bucket=payload.location_bucket,
        device_id=payload.device_id,
        source_ip_demo=payload.source_ip_demo,
        source_event_id=event_id,
        actor_id=principal.user_id,
        actor_role=principal.role,
        request_id=getattr(request.state, "request_id", "ingest"),
        is_simulation=True,
    )


@router.post("/csv-preview")
async def preview_csv_upload(
    file: UploadFile = File(...),
    _principal: Principal = Depends(require_capability("transaction.ingest")),
) -> dict[str, Any]:
    settings = get_settings()
    if file.content_type not in ("text/csv", "application/csv", "application/vnd.ms-excel", "text/plain"):
        raise HTTPException(status_code=400, detail="Only CSV files are accepted")
    raw = await file.read(settings.max_csv_upload_bytes + 1)
    if len(raw) > settings.max_csv_upload_bytes:
        raise HTTPException(status_code=413, detail="CSV exceeds maximum allowed upload size (2 MB)")

    text = raw.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    required_cols = {"amount", "channel"}
    headers = set(reader.fieldnames or [])
    missing = sorted(required_cols - headers)
    preview_rows = []
    for idx, row in enumerate(reader):
        if idx >= 10:
            break
        preview_rows.append(row)
    return {
        "headers": list(reader.fieldnames or []),
        "missing_required_columns": missing,
        "valid_schema": len(missing) == 0,
        "preview_rows": preview_rows,
    }


@router.post("/csv-import")
async def import_csv_transactions(
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(require_capability("transaction.ingest")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    if file.content_type not in ("text/csv", "application/csv", "application/vnd.ms-excel", "text/plain"):
        raise HTTPException(status_code=400, detail="Only CSV files are accepted")
    raw = await file.read(settings.max_csv_upload_bytes + 1)
    if len(raw) > settings.max_csv_upload_bytes:
        raise HTTPException(status_code=413, detail="CSV exceeds maximum allowed upload size")

    text = raw.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    account = db.execute(select(Account).where(Account.customer_id == "cust-ananya-001")).scalar_one_or_none()
    customer = db.get(Customer, account.customer_id) if account else None
    if not account or not customer:
        raise HTTPException(status_code=404, detail="Default synthetic account missing")

    imported = 0
    flagged = 0
    for idx, row in enumerate(reader):
        if idx >= 50:
            break
        try:
            amt = float(row.get("amount", 0))
            if amt <= 0:
                continue
        except ValueError:
            continue
        res = await ingest_and_score_transaction(
            db,
            account=account,
            customer=customer,
            amount_minor=int(round(amt * 100)),
            currency=(row.get("currency") or "INR")[:3],
            transaction_type="debit",
            channel=(row.get("channel") or "UPI")[:32],
            category=(row.get("category") or "retail")[:48],
            counterparty_ref_masked=(row.get("counterparty") or "CSV-MERCHANT")[:64],
            occurred_at=datetime.now(timezone.utc),
            location_bucket=row.get("location_bucket") or "IN-MH",
            device_id=row.get("device_id") or "dev-ananya-pixel",
            source_ip_demo="198.51.100.90",
            source_event_id=row.get("source_event_id") or f"CSV-{uuid.uuid4().hex[:10]}",
            actor_id=principal.user_id,
            actor_role=principal.role,
            request_id=getattr(request.state, "request_id", "csv-import"),
            is_simulation=True,
        )
        imported += 1
        if res.get("alert_id"):
            flagged += 1
    return {"imported_count": imported, "flagged_count": flagged}


@router.get("/foren-walkthrough")
def get_foren_pptx_walkthrough(
    _principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return the persisted FOREN.pptx 5-transaction ₹1,000..₹2,000 -> ₹80,000 teaching walkthrough."""
    txs = (
        db.execute(
            select(Transaction)
            .where(Transaction.customer_id == "cust-foren-pptx")
            .order_by(Transaction.occurred_at.asc())
        )
        .scalars()
        .all()
    )
    items = []
    for tx in txs:
        sc = db.execute(
            select(AnomalyScore).where(AnomalyScore.transaction_id == tx.transaction_id).order_by(desc(AnomalyScore.scored_at)).limit(1)
        ).scalar_one_or_none()
        items.append(
            {
                "transaction_id": tx.transaction_id,
                "source_event_id": tx.source_event_id,
                "amount_inr": tx.amount_minor / 100.0,
                "channel": tx.channel,
                "occurred_at": tx.occurred_at.isoformat(),
                "risk_band": sc.risk_band if sc else "unknown",
                "isolation_forest_score": sc.isolation_forest_score if sc else 0.0,
                "lof_score": sc.lof_score if sc else 0.0,
                "random_forest_score": sc.random_forest_score if sc else 0.0,
                "statistical_zscore": sc.statistical_zscore if sc else 0.0,
                "combined_risk_score": sc.combined_risk_score if sc else 0.0,
                "reason_codes": sc.reason_codes_json if sc else [],
                "explanation_text": sc.explanation_text if sc else "",
                "feature_contributions": sc.feature_contributions_json if sc else [],
            }
        )
    if not items:
        df = generate_foren_pptx_walkthrough()
        items = df.to_dict(orient="records")
    return {
        "title": "FOREN.pptx Reference Walkthrough (₹1,000–₹2,000 vs ₹80,000)",
        "caveat": "Five sample points are insufficient for a mature customer baseline; shown as an illustrative teaching walkthrough.",
        "items": items,
    }


@router.get("")
def list_transactions(
    search: str | None = Query(default=None, max_length=80),
    channel: str | None = Query(default=None, max_length=32),
    status_filter: str | None = Query(default=None, alias="status", max_length=32),
    risk_band: str | None = Query(default=None, max_length=32),
    min_amount_inr: float | None = Query(default=None, ge=0),
    max_amount_inr: float | None = Query(default=None, ge=0),
    customer_id: str | None = Query(default=None, max_length=40),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Transaction).order_by(desc(Transaction.occurred_at), desc(Transaction.transaction_id))

    # Strict ownership scoping for customers!
    if principal.role == "customer":
        if not principal.customer_id:
            return {"items": [], "total": 0, "page": page, "page_size": page_size}
        stmt = stmt.where(Transaction.customer_id == principal.customer_id)
    elif "transaction.read.all" not in principal.capabilities:
        raise HTTPException(status_code=403, detail="Unauthorized to list transactions")
    elif customer_id:
        stmt = stmt.where(Transaction.customer_id == customer_id)

    if channel:
        stmt = stmt.where(Transaction.channel == channel.upper())
    if status_filter:
        stmt = stmt.where(Transaction.status == status_filter)
    if min_amount_inr is not None:
        stmt = stmt.where(Transaction.amount_minor >= int(min_amount_inr * 100))
    if max_amount_inr is not None:
        stmt = stmt.where(Transaction.amount_minor <= int(max_amount_inr * 100))
    if search:
        like = f"%{search.strip()}%"
        stmt = stmt.where(
            (Transaction.source_event_id.ilike(like))
            | (Transaction.counterparty_ref_masked.ilike(like))
            | (Transaction.category.ilike(like))
            | (Transaction.location_bucket.ilike(like))
        )

    all_rows = db.execute(stmt).scalars().all()

    # Join latest score & filter by risk_band if specified
    enriched = []
    for tx in all_rows:
        sc = db.execute(
            select(AnomalyScore).where(AnomalyScore.transaction_id == tx.transaction_id).order_by(desc(AnomalyScore.scored_at)).limit(1)
        ).scalar_one_or_none()
        if risk_band and (not sc or sc.risk_band != risk_band):
            continue
        cust = db.get(Customer, tx.customer_id)
        enriched.append(
            {
                "transaction_id": tx.transaction_id,
                "source_event_id": tx.source_event_id,
                "customer_id": tx.customer_id,
                "customer_code": cust.customer_code if cust else tx.customer_id,
                "customer_name": cust.full_name if cust else "Unknown",
                "amount_inr": round(tx.amount_minor / 100.0, 2),
                "currency": tx.currency,
                "transaction_type": tx.transaction_type,
                "channel": tx.channel,
                "category": tx.category,
                "counterparty_ref_masked": tx.counterparty_ref_masked,
                "location_bucket": tx.location_bucket,
                "device_id": tx.device_id,
                "source_ip_demo": tx.source_ip_demo,
                "status": tx.status,
                "occurred_at": tx.occurred_at.isoformat(),
                "is_simulation": tx.is_simulation,
                "risk_band": sc.risk_band if sc else "scoring_unavailable",
                "combined_risk_score": sc.combined_risk_score if sc else 0.0,
                "isolation_forest_score": sc.isolation_forest_score if sc else 0.0,
                "lof_score": sc.lof_score if sc else 0.0,
                "random_forest_score": sc.random_forest_score if sc else 0.0,
                "statistical_zscore": sc.statistical_zscore if sc else 0.0,
                "reason_codes": sc.reason_codes_json if sc else [],
                "model_version": sc.model_version if sc else "unavailable",
                "explanation_text": sc.customer_explanation_text if principal.role == "customer" else (sc.explanation_text if sc else ""),
            }
        )

    total = len(enriched)
    start = (page - 1) * page_size
    return {
        "items": enriched[start : start + page_size],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/{transaction_id}")
def get_transaction_detail(
    transaction_id: str,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tx = db.get(Transaction, transaction_id)
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")
    if principal.role == "customer":
        if tx.customer_id != principal.customer_id:
            raise HTTPException(status_code=404, detail="Transaction not found")
    elif "transaction.read.all" not in principal.capabilities:
        raise HTTPException(status_code=403, detail="Forbidden")

    sc = db.execute(
        select(AnomalyScore).where(AnomalyScore.transaction_id == tx.transaction_id).order_by(desc(AnomalyScore.scored_at)).limit(1)
    ).scalar_one_or_none()
    cust = db.get(Customer, tx.customer_id)
    alert = db.execute(select(Alert).where(Alert.transaction_id == tx.transaction_id).limit(1)).scalar_one_or_none()

    # Similar prior transactions for this customer (bounded)
    prior = (
        db.execute(
            select(Transaction)
            .where(Transaction.customer_id == tx.customer_id, Transaction.occurred_at < tx.occurred_at)
            .order_by(desc(Transaction.occurred_at))
            .limit(8)
        )
        .scalars()
        .all()
    )

    return {
        "transaction_id": tx.transaction_id,
        "source_event_id": tx.source_event_id,
        "customer_id": tx.customer_id,
        "customer_code": cust.customer_code if cust else tx.customer_id,
        "customer_name": cust.full_name if cust else "Unknown",
        "amount_inr": round(tx.amount_minor / 100.0, 2),
        "currency": tx.currency,
        "channel": tx.channel,
        "category": tx.category,
        "counterparty_ref_masked": tx.counterparty_ref_masked,
        "occurred_at": tx.occurred_at.isoformat(),
        "received_at": tx.received_at.isoformat(),
        "location_bucket": tx.location_bucket,
        "device_id": tx.device_id,
        "source_ip_demo": tx.source_ip_demo,
        "status": tx.status,
        "is_simulation": tx.is_simulation,
        "alert_id": alert.alert_id if alert else None,
        "score": {
            "score_id": sc.score_id,
            "model_version": sc.model_version,
            "feature_schema_version": sc.feature_schema_version,
            "isolation_forest_score": sc.isolation_forest_score,
            "lof_score": sc.lof_score,
            "random_forest_score": sc.random_forest_score,
            "statistical_zscore": sc.statistical_zscore,
            "combined_risk_score": sc.combined_risk_score,
            "risk_band": sc.risk_band,
            "reason_codes": sc.reason_codes_json,
            "feature_contributions": sc.feature_contributions_json,
            "explanation_text": sc.customer_explanation_text if principal.role == "customer" else sc.explanation_text,
            "baseline_snapshot": sc.baseline_snapshot_json,
            "scored_at": sc.scored_at.isoformat(),
            "disclaimer": "Anomaly scores signal deviation from historical patterns; they are NOT proof of fraud.",
        }
        if sc
        else None,
        "prior_transactions": [
            {
                "transaction_id": p.transaction_id,
                "source_event_id": p.source_event_id,
                "amount_inr": round(p.amount_minor / 100.0, 2),
                "channel": p.channel,
                "occurred_at": p.occurred_at.isoformat(),
                "location_bucket": p.location_bucket,
                "device_id": p.device_id,
            }
            for p in prior
        ],
    }
