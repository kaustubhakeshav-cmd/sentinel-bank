"""End-to-end integration tests: ingestion idempotency, ML scoring, analyst workflow, forensics evidence, and WebSocket auth."""

from __future__ import annotations

import uuid

from tests.conftest import login_as


def test_idempotent_transaction_ingestion_and_conflict(client):
    analyst_headers, _ = login_as(client, "analyst")
    event_id = f"TEST-IDEM-{uuid.uuid4().hex[:8]}"

    payload = {
        "customer_id": "cust-ananya-001",
        "amount_inr": 88000.0,
        "channel": "NEFT",
        "category": "peer_transfer",
        "counterparty_ref_masked": "EXT-IDEM-999",
        "location_bucket": "SIM-FOREIGN-EU",
        "device_id": "unseen-idem-device",
        "source_event_id": event_id,
    }
    first = client.post("/api/v1/transactions/ingest", headers=analyst_headers, json=payload)
    assert first.status_code == 202
    data1 = first.json()
    assert data1["idempotent_replay"] is False
    assert data1["score"]["risk_band"] == "high"
    assert data1["alert_id"] is not None
    assert data1["incident_id"] is not None

    # Exact replay returns original receipt without duplicate creation
    replay = client.post("/api/v1/transactions/ingest", headers=analyst_headers, json=payload)
    assert replay.status_code == 202
    assert replay.json()["idempotent_replay"] is True
    assert replay.json()["transaction_id"] == data1["transaction_id"]

    # Reusing same source_event_id with modified payload returns 409 Conflict
    conflict = client.post(
        "/api/v1/transactions/ingest",
        headers=analyst_headers,
        json={**payload, "amount_inr": 1200.0},
    )
    assert conflict.status_code == 409


def test_analyst_case_optimistic_concurrency_and_forensics_evidence_chain(client):
    analyst_headers, _ = login_as(client, "analyst")
    forensics_headers, _ = login_as(client, "forensics")

    cases = client.get("/api/v1/analyst/cases", headers=analyst_headers).json()
    case = cases[0]
    cid = case["case_id"]
    ver = case["version"]

    # Valid update increments version
    ok = client.patch(
        f"/api/v1/analyst/cases/{cid}",
        headers=analyst_headers,
        json={"status": "investigating", "reason": "Reviewing device telemetry", "expected_version": ver},
    )
    assert ok.status_code == 200
    assert ok.json()["version"] == ver + 1

    # Stale expected_version fails with 409 Conflict
    stale = client.patch(
        f"/api/v1/analyst/cases/{cid}",
        headers=analyst_headers,
        json={"status": "false_positive", "reason": "Stale update", "expected_version": ver},
    )
    assert stale.status_code == 409

    # Forensics runs Threat Simulation Lab scenario -> collects evidence -> verifies SHA-256 -> checks audit chain -> resets sim
    sim = client.post(
        "/api/v1/forensics/simulate",
        headers=forensics_headers,
        json={"scenario_id": "account_takeover", "target_customer_id": "cust-ananya-001"},
    )
    assert sim.status_code == 200
    assert sim.json()["emitted_count"] == 1
    inc_id = sim.json()["results"][0]["incident_id"]
    tx_id = sim.json()["results"][0]["transaction_id"]

    ev = client.post(
        "/api/v1/forensics/evidence",
        headers=forensics_headers,
        json={"incident_id": inc_id, "transaction_id": tx_id, "description": "Pytest forensic preservation"},
    )
    assert ev.status_code == 200
    ev_id = ev.json()["evidence_id"]

    verify = client.get(f"/api/v1/forensics/evidence/{ev_id}/verify", headers=forensics_headers)
    assert verify.status_code == 200
    assert verify.json()["integrity_verified"] is True

    # Approve and fetch Section 110 Incident Report
    approve = client.post(f"/api/v1/forensics/incidents/{inc_id}/approve-report", headers=forensics_headers)
    assert approve.status_code == 200
    report = client.get(f"/api/v1/forensics/incidents/{inc_id}/report", headers=forensics_headers)
    assert report.status_code == 200
    assert report.json()["approval"]["status"] == "FINALIZED"

    # Reset disposable simulation artifacts
    reset = client.post("/api/v1/forensics/simulate/reset", headers=forensics_headers)
    assert reset.status_code == 200
    assert reset.json()["removed_transactions"] >= 1

    # Verify hash-chained audit log continuity
    chain = client.get("/api/v1/forensics/audit-verify", headers=forensics_headers)
    assert chain.status_code == 200
    assert chain.json()["chain_intact"] is True


def test_evidence_tamper_detection_and_customer_admin_workflows(client):
    import os
    from pathlib import Path

    customer_headers, _ = login_as(client, "customer")
    admin_headers, _ = login_as(client, "admin")
    forensics_headers, _ = login_as(client, "forensics")

    # 1. Customer simulated transfer + suspicious report + protection toggle
    ov = client.get("/api/v1/customer/overview", headers=customer_headers)
    assert ov.status_code == 200
    assert ov.json()["security_scorecard"]["score"] >= 40

    tx = client.post(
        "/api/v1/customer/transfer",
        headers=customer_headers,
        json={
            "amount_inr": 1400.0,
            "channel": "UPI",
            "category": "groceries",
            "counterparty_ref_masked": "UPI-FRESH-9912",
            "location_bucket": "IN-MH",
            "device_id": "dev-ananya-pixel",
        },
    )
    assert tx.status_code == 200
    tx_id = tx.json()["transaction_id"]

    rep = client.post(
        f"/api/v1/customer/transactions/{tx_id}/report-suspicious",
        headers=customer_headers,
        json={"reason": "Unrecognized grocery charge during test"},
    )
    assert rep.status_code == 200
    assert rep.json()["status"] == "reported"

    # 2. Forensics evidence tamper detection on disk
    ev_list = client.get("/api/v1/forensics/evidence", headers=forensics_headers).json()
    assert len(ev_list) >= 1
    ev_id = ev_list[0]["evidence_id"]
    ev_ref = ev_list[0]["evidence_ref"]

    # Tamper with vault file on disk and verify hash check detects tampering
    vault_dir = Path(os.environ["EVIDENCE_STORAGE_DIR"])
    files = list(vault_dir.glob(f"{ev_ref}-*.json"))
    assert len(files) >= 1
    target_file = files[0]
    original_bytes = target_file.read_bytes()
    try:
        target_file.write_bytes(original_bytes + b"\n/*tampered*/")
        tamper_check = client.get(f"/api/v1/forensics/evidence/{ev_id}/verify", headers=forensics_headers)
        assert tamper_check.status_code == 200
        assert tamper_check.json()["integrity_verified"] is False
    finally:
        target_file.write_bytes(original_bytes)
        client.get(f"/api/v1/forensics/evidence/{ev_id}/verify", headers=forensics_headers)

    # 3. Admin emergency read-only mode blocks ingestion and restores cleanly
    pause = client.put(
        "/api/v1/admin/settings",
        headers=admin_headers,
        json={
            "emergency_controls": {
                "demo_ingestion_paused": False,
                "alert_fanout_paused": False,
                "read_only_mode": True,
            },
            "reason": "Pytest emergency read-only verification",
        },
    )
    assert pause.status_code == 200

    analyst_headers, _ = login_as(client, "analyst")
    blocked = client.post(
        "/api/v1/transactions/ingest",
        headers=analyst_headers,
        json={"amount_inr": 2500, "channel": "UPI"},
    )
    assert blocked.status_code == 503

    restore = client.put(
        "/api/v1/admin/settings",
        headers=admin_headers,
        json={
            "emergency_controls": {
                "demo_ingestion_paused": False,
                "alert_fanout_paused": False,
                "read_only_mode": False,
            },
            "reason": "Pytest restore normal operation",
        },
    )
    assert restore.status_code == 200


def test_customer_budget_aware_risk_bands_low_medium_high(client):
    customer_headers, _ = login_as(client, "customer")

    # Configure budget alert threshold = ₹25,000, daily limit = ₹150,000
    lim = client.patch(
        "/api/v1/customer/limits",
        headers=customer_headers,
        json={"daily_limit_inr": 150000.0, "tx_alert_threshold_inr": 25000.0},
    )
    assert lim.status_code == 200

    low_res = client.post(
        "/api/v1/customer/transfer",
        headers=customer_headers,
        json={
            "amount_inr": 1500.0,
            "channel": "UPI",
            "category": "groceries",
            "counterparty_ref_masked": "UPI-FRESH-9912",
            "location_bucket": "IN-MH",
            "device_id": "dev-ananya-pixel",
        },
    )
    assert low_res.status_code == 200
    assert low_res.json()["score"]["risk_band"] == "low"

    med_res = client.post(
        "/api/v1/customer/transfer",
        headers=customer_headers,
        json={
            "amount_inr": 16000.0,
            "channel": "UPI",
            "category": "retail",
            "counterparty_ref_masked": "UPI-FRESH-9912",
            "location_bucket": "IN-MH",
            "device_id": "dev-ananya-pixel",
        },
    )
    assert med_res.status_code == 200
    assert med_res.json()["score"]["risk_band"] == "medium"

    high_res = client.post(
        "/api/v1/customer/transfer",
        headers=customer_headers,
        json={
            "amount_inr": 45000.0,
            "channel": "NEFT",
            "category": "peer_transfer",
            "counterparty_ref_masked": "EXT-BUDGET-SPIKE",
            "location_bucket": "IN-MH",
            "device_id": "dev-ananya-pixel",
        },
    )
    assert high_res.status_code == 200
    assert high_res.json()["score"]["risk_band"] == "high"


def test_websocket_authentication_and_snapshot(client):
    import pytest
    from starlette.websockets import WebSocketDisconnect

    # Ensure no prior session cookie remains on the shared TestClient
    client.cookies.clear()

    # Unauthenticated websocket closes with 4401
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/stream") as ws:
            ws.receive_json()
    assert exc_info.value.code == 4401

    _, login_data = login_as(client, "forensics")
    token = login_data["access_token"]
    with client.websocket_connect(f"/ws/stream?token={token}") as ws:
        msg = ws.receive_json()
        assert msg["event_type"] == "snapshot"
        assert msg["role"] == "forensics"
