"""Authenticated WebSocket endpoint and liveness/readiness health endpoints."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
import jwt
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.security import decode_access_token
from app.db.models import Customer, SessionRecord, User
from app.db.session import SessionLocal, get_db
from app.domains.detection.scoring import scoring_service
from app.domains.ws.bus import ClientSubscription, event_bus

ws_router = APIRouter(tags=["realtime"])
health_router = APIRouter(prefix="/api/v1/health", tags=["health"])


@health_router.get("/live")
def liveness() -> dict[str, str]:
    return {"status": "alive", "service": "sentinel-bank-api", "timestamp": datetime.now(timezone.utc).isoformat()}


@health_router.get("/ready")
def readiness(db: Session = Depends(get_db)) -> dict[str, Any]:
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    return {
        "status": "ready" if (db_ok and scoring_service.loaded) else "degraded",
        "database_ready": db_ok,
        "ml_loaded": scoring_service.loaded,
        "ml_version": scoring_service.active_version,
        "websocket_clients": event_bus.client_count(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@ws_router.websocket("/ws/stream")
async def realtime_stream(ws: WebSocket, token: str | None = Query(default=None)) -> None:
    raw_token = token or ws.cookies.get("sentinel_access")
    if not raw_token:
        await ws.close(code=4401)
        return

    try:
        claims = decode_access_token(raw_token)
    except jwt.PyJWTError:
        await ws.close(code=4401)
        return

    user_id = claims.get("sub")
    session_id = claims.get("sid")
    if not user_id or not session_id:
        await ws.close(code=4401)
        return

    with SessionLocal() as db:
        user = db.get(User, user_id)
        sess = db.get(SessionRecord, session_id)
        if not user or not user.is_active or not sess or sess.is_revoked:
            await ws.close(code=4401)
            return
        if user.mfa_enabled and not sess.mfa_verified:
            await ws.close(code=4403)
            return
        cust = db.execute(select(Customer).where(Customer.user_id == user.user_id)).scalar_one_or_none()
        sub = ClientSubscription(
            websocket=ws,
            user_id=user.user_id,
            role=user.primary_role,
            customer_id=cust.customer_id if cust else None,
        )

    await ws.accept()
    conn_id = await event_bus.register(sub)
    try:
        # Send recent authorized events snapshot upon connection/reconnect
        snapshot = event_bus.recent_for(sub.role, sub.customer_id, limit=20)
        await ws.send_json({"event_type": "snapshot", "role": sub.role, "events": snapshot})
        while True:
            # Periodic heartbeat & keepalive
            try:
                msg = await asyncio.wait_for(ws.receive_text(), timeout=25.0)
                if msg == "ping":
                    await ws.send_json({"event_type": "pong", "ts": datetime.now(timezone.utc).isoformat()})
            except asyncio.TimeoutError:
                await ws.send_json({"event_type": "heartbeat", "ts": datetime.now(timezone.utc).isoformat()})
    except WebSocketDisconnect:
        pass
    finally:
        await event_bus.unregister(conn_id)
