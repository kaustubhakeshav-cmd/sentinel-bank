"""Seed realistic synthetic academic prototype data, demo accounts, FOREN.pptx walkthrough, and cyber telemetry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import random
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rbac import ROLE_CAPABILITIES
from app.core.security import hash_password, sha256_hex
from app.db.audit import record_audit_event
from app.db.models import (
    Account,
    Alert,
    AnomalyScore,
    Beneficiary,
    Case,
    CaseAlertLink,
    CaseNote,
    CustodyEvent,
    Customer,
    CustomerProfile,
    Device,
    EvidenceRecord,
    ForensicIncident,
    InAppNotification,
    LoginActivity,
    ModelVersionRecord,
    NotificationPreference,
    Permission,
    Role,
    RolePermission,
    SystemSetting,
    Transaction,
    User,
    UserRole,
)
from app.domains.detection.scoring import scoring_service
from sentinel_ml.datasets import generate_foren_pptx_walkthrough

DEMO_USERS = [
    ("admin", "admin@sentinelbank.demo", "Aarav Mehta (Bank Admin)", "admin"),
    ("analyst", "analyst@sentinelbank.demo", "Priya Nair (Lead Fraud Analyst)", "analyst"),
    ("analyst2", "analyst2@sentinelbank.demo", "Rohan Kapoor (Fraud Analyst)", "analyst"),
    ("customer", "customer@sentinelbank.demo", "Ananya Sharma (Retail Customer)", "customer"),
    ("customer2", "customer2@sentinelbank.demo", "Vikram Desai (SME Customer)", "customer"),
    ("forensics", "forensics@sentinelbank.demo", "Kavya Iyer (Cyber Forensics Lead)", "forensics"),
]


def seed_database_if_empty(db: Session) -> None:
    """Idempotent seed for roles, permissions, 4 demo users, synthetic transactions, FOREN.pptx walkthrough, and forensic cases."""
    settings = get_settings()

    # 1. Roles & Permissions
    role_descriptions = {
        "admin": "Banking platform governance, RBAC, health monitoring, and emergency controls",
        "analyst": "Anomaly investigation, ML model explanation, and case triage",
        "customer": "Personal secure banking portal, transaction confirmation, and self-protection",
        "forensics": "Cyber forensics, simulated attack monitoring, SHA-256 evidence, and incident response",
    }
    for rname, rdesc in role_descriptions.items():
        if not db.execute(select(Role).where(Role.name == rname)).scalar_one_or_none():
            db.add(Role(name=rname, description=rdesc))

    all_perms = sorted({p for caps in ROLE_CAPABILITIES.values() for p in caps})
    for pcode in all_perms:
        if not db.execute(select(Permission).where(Permission.code == pcode)).scalar_one_or_none():
            db.add(Permission(code=pcode, description=f"Capability {pcode}"))

    for rname, caps in ROLE_CAPABILITIES.items():
        for pcode in caps:
            exists = db.execute(
                select(RolePermission).where(RolePermission.role_name == rname, RolePermission.perm_code == pcode)
            ).scalar_one_or_none()
            if not exists:
                db.add(RolePermission(role_name=rname, perm_code=pcode))

    # 2. System settings
    default_settings = {
        "escalation_policy": {"medium_threshold": 0.45, "high_threshold": 0.68, "auto_escalate_high": True},
        "mfa_policy": {"enforce_admin": False, "enforce_forensics": False, "enforce_analyst": False, "enforce_customer": False},
        "emergency_controls": {"demo_ingestion_paused": False, "alert_fanout_paused": False, "read_only_mode": False},
        "suspicious_ips": [
            {"ip_demo": "203.0.113.88", "reputation": "high_risk", "tag": "Simulated Credential Stuffing Exit", "blocked": True},
            {"ip_demo": "203.0.113.142", "reputation": "suspicious", "tag": "Simulated Tor/VPN Exit", "blocked": False},
            {"ip_demo": "198.51.100.241", "reputation": "medium_risk", "tag": "Simulated Phishing Proxy", "blocked": False},
        ],
    }
    for k, val in default_settings.items():
        if not db.get(SystemSetting, k):
            db.add(SystemSetting(key=k, value_json=val, updated_by="seed"))

    # 3. Model Version Record
    if scoring_service.loaded and not db.get(ModelVersionRecord, scoring_service.active_version):
        checksums = scoring_service.metadata.get("checksums_sha256", {})
        db.add(
            ModelVersionRecord(
                model_version=scoring_service.active_version,
                algorithm="IsolationForest + LOF(novelty) + RandomForest + StatisticalMAD",
                feature_schema_version=scoring_service.metadata.get("feature_schema_version", "1.0.0"),
                checksum_sha256=checksums.get("isolation_forest.joblib", "0" * 64),
                thresholds_json=scoring_service.metadata.get("thresholds", {}),
                metrics_json=scoring_service.evaluation.get("test", {}),
                status="active",
            )
        )

    db.commit()

    # Skip demo user/transaction seeding if disabled or already seeded
    if not settings.enable_demo_seed:
        return
    if db.execute(select(User).where(User.username == "admin")).scalar_one_or_none():
        return

    demo_pw_hash = hash_password(settings.demo_seed_password)
    users_by_name: dict[str, User] = {}
    for uname, email, fname, role in DEMO_USERS:
        u = User(
            username=uname,
            email=email,
            full_name=fname,
            password_hash=demo_pw_hash,
            primary_role=role,
            is_active=True,
            mfa_enabled=False,
        )
        db.add(u)
        db.flush()
        db.add(UserRole(user_id=u.user_id, role_name=role))
        db.add(NotificationPreference(user_id=u.user_id))
        users_by_name[uname] = u

    # 4. Customers & Accounts (Primary customer + FOREN.pptx walkthrough customer + SME customer)
    cust_primary = Customer(
        customer_id="cust-ananya-001",
        user_id=users_by_name["customer"].user_id,
        customer_code="CUST-SB-1001",
        full_name="Ananya Sharma",
        home_region="IN-MH",
        status="active",
        daily_limit_minor=15_000_000,
        tx_alert_threshold_minor=2_500_000,
    )
    cust_sme = Customer(
        customer_id="cust-vikram-002",
        user_id=users_by_name["customer2"].user_id,
        customer_code="CUST-SB-1002",
        full_name="Vikram Desai",
        home_region="IN-KA",
        status="active",
        daily_limit_minor=50_000_000,
        tx_alert_threshold_minor=10_000_000,
    )
    cust_foren = Customer(
        customer_id="cust-foren-pptx",
        user_id=None,
        customer_code="CUST-FOREN-PPTX",
        full_name="FOREN.pptx Reference Customer",
        home_region="IN-MH",
        status="active",
        daily_limit_minor=20_000_000,
        tx_alert_threshold_minor=2_000_000,
    )
    db.add_all([cust_primary, cust_sme, cust_foren])
    db.flush()

    acc_primary = Account(
        account_id="acc-ananya-001",
        customer_id=cust_primary.customer_id,
        account_number_masked="SB-XXXX-4821",
        balance_minor=24_850_000,  # ₹248,500.00
        currency="INR",
    )
    acc_sme = Account(
        account_id="acc-vikram-002",
        customer_id=cust_sme.customer_id,
        account_number_masked="SB-XXXX-7790",
        balance_minor=92_400_000,  # ₹924,000.00
        currency="INR",
    )
    acc_foren = Account(
        account_id="acc-foren-pptx",
        customer_id=cust_foren.customer_id,
        account_number_masked="SB-XXXX-1080",
        balance_minor=18_500_000,
        currency="INR",
    )
    db.add_all([acc_primary, acc_sme, acc_foren])

    # Devices & Beneficiaries
    db.add_all(
        [
            Device(
                device_id="dev-ananya-pixel",
                customer_id=cust_primary.customer_id,
                device_fingerprint="fp-pixel8-ananya",
                device_label="Pixel 8 Pro (Android)",
                os_family="Android 15",
                browser_family="SentinelMobile",
                is_trusted=True,
            ),
            Device(
                device_id="dev-ananya-mac",
                customer_id=cust_primary.customer_id,
                device_fingerprint="fp-macbook-ananya",
                device_label="MacBook Air Safari",
                os_family="macOS",
                browser_family="Safari",
                is_trusted=True,
            ),
            Device(
                device_id="dev-vikram-iphone",
                customer_id=cust_sme.customer_id,
                device_fingerprint="fp-iphone15-vikram",
                device_label="iPhone 15 Pro",
                os_family="iOS 18",
                browser_family="SentinelMobile",
                is_trusted=True,
            ),
            Device(
                device_id="dev-foren-primary",
                customer_id=cust_foren.customer_id,
                device_fingerprint="fp-foren-trusted",
                device_label="Trusted Customer Android",
                os_family="Android",
                browser_family="SentinelMobile",
                is_trusted=True,
            ),
        ]
    )

    db.add_all(
        [
            Beneficiary(
                customer_id=cust_primary.customer_id,
                alias_name="FreshMart Groceries",
                account_ref_masked="UPI-FRESH-9912",
                bank_code="HDFC-SIM",
                is_trusted=True,
            ),
            Beneficiary(
                customer_id=cust_primary.customer_id,
                alias_name="City Power Utility",
                account_ref_masked="BILL-ELEC-4410",
                bank_code="SBI-SIM",
                is_trusted=True,
            ),
            Beneficiary(
                customer_id=cust_primary.customer_id,
                alias_name="Riya Verma (Family)",
                account_ref_masked="UPI-RIYA-2209",
                bank_code="ICICI-SIM",
                is_trusted=True,
            ),
        ]
    )
    db.flush()

    # 5. Seed baseline history for Ananya + Vikram + FOREN.pptx walkthrough
    now = datetime.now(timezone.utc)
    rng = random.Random(42)

    history_cache: dict[str, list[dict]] = {
        cust_primary.customer_id: [],
        cust_sme.customer_id: [],
        cust_foren.customer_id: [],
    }

    def _ingest_seed_tx(
        *,
        customer: Customer,
        account: Account,
        amount_inr: float,
        channel: str,
        category: str,
        counterparty: str,
        occurred_at: datetime,
        location_bucket: str,
        device_id: str,
        source_ip_demo: str,
        event_id: str,
        tx_type: str = "debit",
    ) -> tuple[Transaction, AnomalyScore, Alert | None]:
        hist = history_cache[customer.customer_id]
        cand = {
            "amount": amount_inr,
            "currency": "INR",
            "channel": channel,
            "counterparty_ref_masked": counterparty,
            "occurred_at": occurred_at,
            "location_bucket": location_bucket,
            "device_id": device_id,
        }
        score_res = scoring_service.score_transaction(history_records=hist, candidate=cand)
        status = "under_review" if score_res["risk_band"] == "high" else "completed"
        amount_minor = int(round(amount_inr * 100))

        raw_ev = {
            "source_event_id": event_id,
            "customer_id": customer.customer_id,
            "amount_inr": amount_inr,
            "channel": channel,
            "location_bucket": location_bucket,
            "device_id": device_id,
            "is_simulation": True,
        }
        tx = Transaction(
            account_id=account.account_id,
            customer_id=customer.customer_id,
            amount_minor=amount_minor,
            currency="INR",
            transaction_type=tx_type,
            channel=channel,
            category=category,
            counterparty_ref_masked=counterparty,
            occurred_at=occurred_at,
            received_at=occurred_at + timedelta(seconds=1),
            location_bucket=location_bucket,
            device_id=device_id,
            source_ip_demo=source_ip_demo,
            status=status,
            source_event_id=event_id,
            idempotency_payload_hash=sha256_hex(json.dumps(raw_ev, sort_keys=True)),
            raw_event_json=raw_ev,
            is_simulation=True,
        )
        db.add(tx)
        db.flush()

        sc = AnomalyScore(
            transaction_id=tx.transaction_id,
            model_version=score_res["model_version"],
            feature_schema_version=score_res["feature_schema_version"],
            isolation_forest_score=score_res["isolation_forest_score"],
            lof_score=score_res["lof_score"],
            random_forest_score=score_res["random_forest_score"],
            statistical_zscore=score_res["statistical_zscore"],
            combined_risk_score=score_res["combined_risk_score"],
            risk_band=score_res["risk_band"],
            reason_codes_json=score_res["reason_codes"],
            feature_contributions_json=score_res["feature_contributions"],
            explanation_text=score_res["explanation_text"],
            customer_explanation_text=score_res["customer_explanation_text"],
            baseline_snapshot_json=score_res["baseline_snapshot"],
        )
        db.add(sc)
        db.flush()

        created_alert = None
        if score_res["risk_band"] in ("medium", "high"):
            created_alert = Alert(
                transaction_id=tx.transaction_id,
                customer_id=customer.customer_id,
                score_id=sc.score_id,
                risk_band=score_res["risk_band"],
                status="open",
                source="ml_engine",
                assigned_analyst_id=users_by_name["analyst"].user_id if score_res["risk_band"] == "high" else None,
            )
            db.add(created_alert)
            db.flush()

        # Anti-poisoning: only benign low-risk txs update rolling history
        if score_res["risk_band"] in ("low", "insufficient_data"):
            hist.append(cand)

        return tx, sc, created_alert

    # Normal history for Ananya (18 transactions)
    normal_merchants = [
        ("UPI-FRESH-9912", "groceries", 1150.0, "UPI"),
        ("BILL-ELEC-4410", "utilities", 1850.0, "MOBILE_APP"),
        ("UPI-RIYA-2209", "peer_transfer", 1400.0, "UPI"),
        ("METRO-TRANSIT-01", "travel", 480.0, "UPI"),
        ("PHARMACY-PLUS-09", "retail", 920.0, "CARD_ECOM"),
    ]
    for i in range(18):
        m_cp, m_cat, m_amt, m_ch = normal_merchants[i % len(normal_merchants)]
        amt = round(m_amt * rng.uniform(0.8, 1.35), 2)
        occ = (now - timedelta(days=20 - i)).replace(hour=rng.choice([10, 13, 18, 20]), minute=rng.randint(5, 50))
        _ingest_seed_tx(
            customer=cust_primary,
            account=acc_primary,
            amount_inr=amt,
            channel=m_ch,
            category=m_cat,
            counterparty=m_cp,
            occurred_at=occ,
            location_bucket="IN-MH",
            device_id="dev-ananya-pixel",
            source_ip_demo="198.51.100.14",
            event_id=f"SEED-ANANYA-N-{i:03d}",
        )

    # One realistic high-risk simulated anomaly for Ananya (triggers Alert + Case + Incident + Evidence)
    anom_tx, anom_sc, anom_alert = _ingest_seed_tx(
        customer=cust_primary,
        account=acc_primary,
        amount_inr=84_500.0,
        channel="NEFT",
        category="peer_transfer",
        counterparty="EXT-UNKNOWN-7741",
        occurred_at=(now - timedelta(hours=3)).replace(hour=2, minute=41),
        location_bucket="SIM-FOREIGN-EU",
        device_id="rogue-headless-linux-99",
        source_ip_demo="203.0.113.88",
        event_id="SEED-ANANYA-ANOM-001",
    )

    # Normal history + 1 medium alert for Vikram (SME)
    for i in range(12):
        occ = (now - timedelta(days=15 - i)).replace(hour=rng.choice([11, 15, 17]), minute=15)
        _ingest_seed_tx(
            customer=cust_sme,
            account=acc_sme,
            amount_inr=round(14000.0 * rng.uniform(0.75, 1.3), 2),
            channel="WEB_BANKING",
            category="utilities",
            counterparty=f"VENDOR-BLR-{i % 4}",
            occurred_at=occ,
            location_bucket="IN-KA",
            device_id="dev-vikram-iphone",
            source_ip_demo="198.51.100.77",
            event_id=f"SEED-VIKRAM-N-{i:03d}",
        )
    _ingest_seed_tx(
        customer=cust_sme,
        account=acc_sme,
        amount_inr=165_000.0,
        channel="IMPS",
        category="peer_transfer",
        counterparty="EXT-SHELL-204",
        occurred_at=now - timedelta(hours=6),
        location_bucket="IN-DL",
        device_id="unseen-win-edge-44",
        source_ip_demo="203.0.113.142",
        event_id="SEED-VIKRAM-ANOM-001",
    )

    # Exact FOREN.pptx walkthrough (₹1,000, ₹1,500, ₹2,000, ₹1,200 -> ₹80,000)
    pptx_df = generate_foren_pptx_walkthrough()
    foren_last_tx = None
    foren_last_alert = None
    for row in pptx_df.itertuples(index=False):
        tx_f, _, al_f = _ingest_seed_tx(
            customer=cust_foren,
            account=acc_foren,
            amount_inr=float(row.amount),
            channel=str(row.channel),
            category=str(row.category),
            counterparty=str(row.counterparty_ref_masked),
            occurred_at=row.occurred_at.to_pydatetime(),
            location_bucket=str(row.location_bucket),
            device_id=str(row.device_id),
            source_ip_demo=str(row.source_ip_demo),
            event_id=str(row.source_event_id),
        )
        foren_last_tx = tx_f
        foren_last_alert = al_f

    # Customer Profiles
    db.add_all(
        [
            CustomerProfile(
                customer_id=cust_primary.customer_id,
                profile_version=1,
                observation_count=18,
                median_amount_minor=125_000,
                mad_amount_minor=42_000,
                typical_hours_json=[10, 13, 18, 20],
                known_channels_json=["UPI", "MOBILE_APP", "CARD_ECOM"],
                last_location="IN-MH",
                quality_flag="ok",
            ),
            CustomerProfile(
                customer_id=cust_sme.customer_id,
                profile_version=1,
                observation_count=12,
                median_amount_minor=1_400_000,
                mad_amount_minor=310_000,
                typical_hours_json=[11, 15, 17],
                known_channels_json=["WEB_BANKING"],
                last_location="IN-KA",
                quality_flag="ok",
            ),
            CustomerProfile(
                customer_id=cust_foren.customer_id,
                profile_version=1,
                observation_count=4,
                median_amount_minor=135_000,
                mad_amount_minor=37_000,
                typical_hours_json=[10, 11, 14, 18],
                known_channels_json=["UPI", "MOBILE_APP"],
                last_location="IN-MH",
                quality_flag="insufficient_history",
            ),
        ]
    )

    # 6. Analyst Case linking Ananya's anomalous transaction
    case1 = Case(
        case_ref="CASE-2026-001",
        title="High-value off-peak transfer from unseen device & foreign exit IP",
        priority="high",
        status="investigating",
        assigned_analyst_id=users_by_name["analyst"].user_id,
        customer_id=cust_primary.customer_id,
        version=1,
    )
    db.add(case1)
    db.flush()
    if anom_alert:
        db.add(CaseAlertLink(case_id=case1.case_id, alert_id=anom_alert.alert_id))
    db.add(
        CaseNote(
            case_id=case1.case_id,
            author_id=users_by_name["analyst"].user_id,
            author_role="analyst",
            note_type="note",
            content=(
                "Initial triage: ₹84,500 NEFT transfer deviates sharply from customer median (~₹1,250). "
                "Correlated with unseen Linux browser fingerprint and simulated EU exit IP."
            ),
        )
    )

    # 7. Cyber Forensics Incident + SHA-256 Evidence Locker + Custody Chain
    incident1 = ForensicIncident(
        incident_ref="INC-2026-001",
        title="Simulated Account Takeover & Cross-Region NEFT Attempt",
        severity="high",
        incident_type="account_takeover",
        status="preserved",
        customer_id=cust_primary.customer_id,
        related_transaction_id=anom_tx.transaction_id,
        source_ip_demo="203.0.113.88",
        device_ref="rogue-headless-linux-99",
        geo_origin="IN-MH",
        geo_target="SIM-FOREIGN-EU",
        mitre_tactic="TA0006 / T1078 - Valid Accounts",
        is_simulation=True,
        simulation_scenario_id="SIM-ATO-SEED",
        assigned_investigator_id=users_by_name["forensics"].user_id,
        timeline_json=[
            {"ts": (now - timedelta(hours=3, minutes=12)).isoformat(), "source": "auth_telemetry", "event": "3 failed logins from 203.0.113.88"},
            {"ts": (now - timedelta(hours=3, minutes=4)).isoformat(), "source": "auth_telemetry", "event": "Login succeeded from new device rogue-headless-linux-99"},
            {"ts": (now - timedelta(hours=3)).isoformat(), "source": "ml_engine", "event": f"Transaction {anom_tx.source_event_id} flagged HIGH risk (score {anom_sc.combined_risk_score})"},
        ],
        containment_actions_json=[
            {"action": "Simulated suspicious IP tagged high_risk", "actor": "system", "at": (now - timedelta(hours=2, minutes=58)).isoformat()}
        ],
    )
    db.add(incident1)
    db.flush()

    ev_dir = settings.evidence_dir_path
    ev_payload = {
        "evidence_ref": "EV-2026-001",
        "simulation_disclaimer": "SYNTHETIC ACADEMIC PROTOTYPE TELEMETRY",
        "incident_ref": incident1.incident_ref,
        "source_event_id": anom_tx.source_event_id,
        "transaction_id": anom_tx.transaction_id,
        "customer_code": cust_primary.customer_code,
        "amount_minor": anom_tx.amount_minor,
        "currency": "INR",
        "source_ip_demo": "203.0.113.88",
        "device_ref": "rogue-headless-linux-99",
        "anomaly_score": anom_sc.combined_risk_score,
        "reason_codes": anom_sc.reason_codes_json,
        "captured_at": now.isoformat(),
    }
    ev_bytes = json.dumps(ev_payload, indent=2, sort_keys=True).encode("utf-8")
    ev_filename = f"EV-2026-001-{uuid.uuid4().hex[:8]}.json"
    ev_path = ev_dir / ev_filename
    ev_path.write_bytes(ev_bytes)
    ev_sha = hashlib.sha256(ev_bytes).hexdigest()

    ev1 = EvidenceRecord(
        evidence_ref="EV-2026-001",
        incident_id=incident1.incident_id,
        case_id=case1.case_id,
        source_event_id=anom_tx.source_event_id,
        collector_id=users_by_name["forensics"].user_id,
        media_type="application/json",
        storage_ref=ev_filename,
        sha256_digest=ev_sha,
        description="Canonical transaction, device fingerprint, and anomaly score telemetry snapshot",
        is_verified=True,
    )
    db.add(ev1)
    db.flush()
    db.add(
        CustodyEvent(
            evidence_id=ev1.evidence_id,
            actor_id=users_by_name["forensics"].user_id,
            actor_role="forensics",
            action="collected",
            request_id="seed-init",
            notes="Initial automated forensic preservation upon high-risk ATO signal",
        )
    )

    # 8. Login activity history (normal + failed credential stuffing simulation)
    for idx in range(4):
        db.add(
            LoginActivity(
                user_id=users_by_name["customer"].user_id,
                username_attempted="customer",
                success=False,
                failure_reason="Invalid password (Simulated brute-force)",
                ip_demo="203.0.113.88",
                location_bucket="SIM-FOREIGN-EU",
                device_fingerprint="fp-headless-bot",
                is_new_device=True,
                is_simulation=True,
                occurred_at=now - timedelta(hours=3, minutes=15 - idx),
            )
        )
    db.add(
        LoginActivity(
            user_id=users_by_name["customer"].user_id,
            username_attempted="customer",
            success=True,
            ip_demo="198.51.100.14",
            location_bucket="IN-MH",
            device_fingerprint="fp-pixel8-ananya",
            is_new_device=False,
            is_simulation=True,
            occurred_at=now - timedelta(hours=1),
        )
    )

    # 9. Customer In-App Notification for unusual payment
    db.add(
        InAppNotification(
            user_id=users_by_name["customer"].user_id,
            title="Unusual Payment Review Recommended",
            message=(
                "We noticed a simulated payment of INR 84,500.00 via NEFT that differs from your usual activity. "
                "Please confirm whether you recognize this transfer."
            ),
            severity="warning",
            deep_link="/customer",
            event_key="seed-notif-ananya-anom-1",
        )
    )

    # 10. Initial audit event
    record_audit_event(
        db,
        actor_id="system",
        actor_role="system",
        action="platform.seed.completed",
        resource_type="database",
        resource_id="sentinel_bank",
        outcome="success",
        request_id="seed-init",
        metadata={"foren_pptx_last_tx": foren_last_tx.source_event_id if foren_last_tx else "none", "foren_alert": bool(foren_last_alert)},
    )
    db.commit()
