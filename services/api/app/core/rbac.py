"""Server-side RBAC capability definitions, rate limiting, and audit helpers."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import json
import logging
import time
from typing import Any

from fastapi import HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import get_settings
from app.core.security import sha256_hex

logger = logging.getLogger(__name__)

bearer_scheme = HTTPBearer(auto_error=False)

ROLE_CAPABILITIES: dict[str, set[str]] = {
    "admin": {
        "user.read",
        "user.manage",
        "role.manage",
        "session.read",
        "session.revoke",
        "system.health",
        "system.configure",
        "audit.read",
        "model.read",
        "model.deploy",
        "transaction.read.all",
        "transaction.ingest",
        "alert.read",
    },
    "analyst": {
        "transaction.read.all",
        "transaction.ingest",
        "detection.score",
        "alert.read",
        "alert.assign",
        "case.create",
        "case.read",
        "case.update",
        "case.note",
        "case.export",
        "customer.profile.read",
        "model.read",
        "ai.assist.analyst",
    },
    "customer": {
        "transaction.read.own",
        "transaction.create.own",
        "account.read.own",
        "account.manage.own",
        "alert.report.own",
        "session.read.own",
        "session.revoke.own",
        "mfa.manage.own",
        "ai.assist.customer",
    },
    "forensics": {
        "incident.read",
        "incident.manage",
        "evidence.collect",
        "evidence.read",
        "evidence.export",
        "simulation.run",
        "audit.read",
        "audit.verify",
        "transaction.read.all",
        "alert.read",
        "threat_intel.read",
        "ai.assist.forensics",
    },
}


class InMemoryRateLimiter:
    """Sliding-window rate limiter with optional Redis backing."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._redis = None
        settings = get_settings()
        if settings.redis_url:
            try:
                import redis

                client = redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=1)
                client.ping()
                self._redis = client
            except Exception:
                self._redis = None

    def check(self, key: str, limit: int, window_seconds: int = 60) -> None:
        now = time.time()
        if self._redis is not None:
            try:
                rkey = f"rl:{key}"
                pipe = self._redis.pipeline()
                pipe.zremrangebyscore(rkey, 0, now - window_seconds)
                pipe.zadd(rkey, {str(now): now})
                pipe.zcard(rkey)
                pipe.expire(rkey, window_seconds + 5)
                _, _, count, _ = pipe.execute()
                if int(count) > limit:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limit exceeded. Please wait before retrying.",
                    )
                return
            except HTTPException:
                raise
            except Exception as exc:
                # Fail safely into in-memory limiter rather than silently bypassing limits
                logger.warning("Redis rate limiter unavailable, using in-memory fallback: %s", exc)

        bucket = self._buckets[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before retrying.",
            )
        bucket.append(now)


rate_limiter = InMemoryRateLimiter()


@dataclass
class Principal:
    user_id: str
    username: str
    email: str
    full_name: str
    role: str
    capabilities: set[str]
    session_id: str
    mfa_verified: bool
    customer_id: str | None = None


def extract_token_from_request(request: Request, creds: HTTPAuthorizationCredentials | None) -> str | None:
    if creds and creds.credentials:
        return creds.credentials
    cookie_token = request.cookies.get("sentinel_access")
    if cookie_token:
        return cookie_token
    return None


def compute_audit_entry_hash(
    *,
    seq_no: int,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str,
    occurred_at_iso: str,
    prev_hash: str,
    metadata: dict[str, Any],
) -> str:
    canonical = json.dumps(
        {
            "seq_no": seq_no,
            "actor_id": actor_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "outcome": outcome,
            "occurred_at": occurred_at_iso,
            "prev_hash": prev_hash,
            "metadata": metadata,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return sha256_hex(canonical)
