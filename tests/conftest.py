"""Pytest fixtures providing isolated temporary SQLite database and evidence vault per test session."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

import pytest

# Ensure services/api and ml/src are importable
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "services" / "api"))
sys.path.insert(0, str(REPO_ROOT / "ml" / "src"))


@pytest.fixture(scope="session")
def client():
    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_test_"))
    db_path = tmp_dir / "test_sentinel.db"
    vault_dir = tmp_dir / "vault"
    vault_dir.mkdir(parents=True, exist_ok=True)

    import os

    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    os.environ["EVIDENCE_STORAGE_DIR"] = str(vault_dir)
    os.environ["MODEL_REGISTRY_DIR"] = str(REPO_ROOT / "ml" / "artifacts")
    os.environ["ENABLE_DEMO_SEED"] = "true"
    os.environ["RATE_LIMIT_LOGIN_PER_MINUTE"] = "200"

    from app.core.config import get_settings

    get_settings.cache_clear()

    # Rebuild engine/session bound to isolated test DB
    import app.db.session as db_session
    from sqlalchemy.orm import sessionmaker

    db_session.engine = db_session._build_engine(os.environ["DATABASE_URL"])
    db_session.SessionLocal = sessionmaker(
        bind=db_session.engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    from fastapi.testclient import TestClient
    from app.main import create_app

    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def login_as(client, username: str, password: str = "SentinelDemo!2026") -> tuple[dict[str, str], dict]:
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": username,
            "password": password,
            "device_label": "Pytest Client",
            "device_fingerprint": f"fp-pytest-{username}",
            "location_bucket": "IN-MH",
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    return headers, data
