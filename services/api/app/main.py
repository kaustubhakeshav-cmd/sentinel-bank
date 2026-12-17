"""FastAPI entrypoint for SENTINEL BANK Modular Monolith."""

from __future__ import annotations

from contextlib import asynccontextmanager
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.db.seed import seed_database_if_empty
from app.db import session as db_session
from app.domains.admin.router import API_METRICS, router as admin_router
from app.domains.ai.router import router as ai_router
from app.domains.analyst.router import router as analyst_router
from app.domains.auth.router import router as auth_router
from app.domains.customer.router import router as customer_router
from app.domains.forensics.router import router as forensics_router
from app.domains.transactions.router import router as transactions_router
from app.domains.ws.router import health_router, ws_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Ensure schema exists & seed baseline roles/demo dataset cleanly on startup
    db_session.Base.metadata.create_all(bind=db_session.engine)
    with db_session.SessionLocal() as db:
        seed_database_if_empty(db)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="SENTINEL BANK API",
        version="1.0.0",
        description=(
            "Academic Prototype: Online Banking Fraud Pattern Analysis & Cyber Forensics Platform. "
            "Synthetic data & simulated telemetry only."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-CSRF-Token"],
    )

    @app.middleware("http")
    async def security_headers_and_telemetry(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = req_id

        # Request size guard
        content_len = request.headers.get("content-length")
        if content_len and int(content_len) > settings.max_csv_upload_bytes + 4096:
            return JSONResponse(status_code=413, content={"detail": "Request payload too large"})

        start = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        API_METRICS["total_requests"] += 1
        if 400 <= response.status_code < 500:
            API_METRICS["error_4xx"] += 1
        elif response.status_code >= 500:
            API_METRICS["error_5xx"] += 1
        API_METRICS["latencies_ms"].append(elapsed_ms)
        if len(API_METRICS["latencies_ms"]) > 1000:
            API_METRICS["latencies_ms"] = API_METRICS["latencies_ms"][-500:]

        # OWASP ASVS security headers
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(transactions_router)
    app.include_router(customer_router)
    app.include_router(analyst_router)
    app.include_router(forensics_router)
    app.include_router(admin_router)
    app.include_router(ai_router)
    app.include_router(ws_router)
    return app


app = create_app()
