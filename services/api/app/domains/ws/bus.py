"""In-memory + optional Redis WebSocket event bus with strict role & customer channel isolation."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Any
import uuid

from fastapi import WebSocket


@dataclass
class ClientSubscription:
    websocket: WebSocket
    user_id: str
    role: str
    customer_id: str | None


class RealtimeEventBus:
    """Publishes real-time banking, alert, and cyber telemetry events only to authorized sockets."""

    def __init__(self) -> None:
        self._clients: dict[str, ClientSubscription] = {}
        self._recent_events: list[dict[str, Any]] = []
        self._lock = asyncio.Lock()

    async def register(self, sub: ClientSubscription) -> str:
        conn_id = str(uuid.uuid4())
        async with self._lock:
            self._clients[conn_id] = sub
        return conn_id

    async def unregister(self, conn_id: str) -> None:
        async with self._lock:
            self._clients.pop(conn_id, None)

    def client_count(self) -> int:
        return len(self._clients)

    def recent_for(self, role: str, customer_id: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
        allowed = [ev for ev in self._recent_events if self._is_authorized(ev, role, customer_id)]
        return allowed[-limit:]

    @staticmethod
    def _is_authorized(event: dict[str, Any], role: str, customer_id: str | None) -> bool:
        target_roles: list[str] = event.get("target_roles", [])
        target_customer_id: str | None = event.get("target_customer_id")
        if role == "customer":
            return bool(customer_id and target_customer_id == customer_id and "customer" in target_roles)
        return role in target_roles

    async def publish(
        self,
        *,
        channel: str,
        event_type: str,
        target_roles: list[str],
        payload: dict[str, Any],
        target_customer_id: str | None = None,
        is_simulation: bool = True,
    ) -> dict[str, Any]:
        envelope = {
            "event_id": str(uuid.uuid4()),
            "channel": channel,
            "event_type": event_type,
            "target_roles": target_roles,
            "target_customer_id": target_customer_id,
            "is_simulation": is_simulation,
            "published_at": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        async with self._lock:
            self._recent_events.append(envelope)
            if len(self._recent_events) > 200:
                self._recent_events = self._recent_events[-200:]
            snapshot = list(self._clients.items())

        dead: list[str] = []
        serialized = json.dumps(envelope, default=str)
        for conn_id, sub in snapshot:
            if not self._is_authorized(envelope, sub.role, sub.customer_id):
                continue
            try:
                await sub.websocket.send_text(serialized)
            except Exception:
                dead.append(conn_id)

        if dead:
            async with self._lock:
                for cid in dead:
                    self._clients.pop(cid, None)
        return envelope


event_bus = RealtimeEventBus()
