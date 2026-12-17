"""Core relational database schema for SENTINEL BANK.

Covers identity/RBAC, banking accounts/transactions, ML profiles/scores,
alerts/cases, cyber forensic incidents/evidence/custody, hash-chained audit logs,
and notifications. Financial amounts use integer minor units (paise/cents).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    user_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(180), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    primary_role: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    mfa_recovery_hashes_json: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    customer: Mapped["Customer | None"] = relationship(back_populates="user", uselist=False)


class Role(Base):
    __tablename__ = "roles"

    role_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False)


class Permission(Base):
    __tablename__ = "permissions"

    perm_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    code: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False)


class RolePermission(Base):
    __tablename__ = "role_permissions"
    __table_args__ = (UniqueConstraint("role_name", "perm_code", name="uq_role_perm"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    role_name: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    perm_code: Mapped[str] = mapped_column(String(80), nullable=False)


class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_name", name="uq_user_role"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    role_name: Mapped[str] = mapped_column(String(32), nullable=False)


class SessionRecord(Base):
    __tablename__ = "sessions"

    session_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    refresh_token_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    device_label: Mapped[str] = mapped_column(String(120), default="Web Browser", nullable=False)
    device_fingerprint: Mapped[str] = mapped_column(String(128), default="fp-unknown", nullable=False)
    ip_masked: Mapped[str] = mapped_column(String(64), default="198.51.100.1", nullable=False)
    location_bucket: Mapped[str] = mapped_column(String(64), default="IN-MH", nullable=False)
    mfa_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class LoginActivity(Base):
    __tablename__ = "login_activities"

    login_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True, index=True)
    username_attempted: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    failure_reason: Mapped[str | None] = mapped_column(String(120), nullable=True)
    ip_demo: Mapped[str] = mapped_column(String(64), default="198.51.100.10", nullable=False)
    location_bucket: Mapped[str] = mapped_column(String(64), default="IN-MH", nullable=False)
    device_fingerprint: Mapped[str] = mapped_column(String(128), default="fp-web", nullable=False)
    is_new_device: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_simulation: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class Customer(Base):
    __tablename__ = "customers"

    customer_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.user_id", ondelete="SET NULL"), unique=True, nullable=True)
    customer_code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    home_region: Mapped[str] = mapped_column(String(40), default="IN-MH", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    daily_limit_minor: Mapped[int] = mapped_column(BigInteger, default=20_000_000, nullable=False)  # ₹200,000
    tx_alert_threshold_minor: Mapped[int] = mapped_column(BigInteger, default=2_500_000, nullable=False)  # ₹25,000
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    user: Mapped["User | None"] = relationship(back_populates="customer")
    accounts: Mapped[list["Account"]] = relationship(back_populates="customer")


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = (CheckConstraint("balance_minor >= 0", name="ck_account_balance_nonneg"),)

    account_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    account_number_masked: Mapped[str] = mapped_column(String(32), nullable=False)
    balance_minor: Mapped[int] = mapped_column(BigInteger, default=15_000_000, nullable=False)  # ₹150,000
    currency: Mapped[str] = mapped_column(String(3), default="INR", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    customer: Mapped["Customer"] = relationship(back_populates="accounts")


class Beneficiary(Base):
    __tablename__ = "beneficiaries"

    beneficiary_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    alias_name: Mapped[str] = mapped_column(String(120), nullable=False)
    account_ref_masked: Mapped[str] = mapped_column(String(64), nullable=False)
    bank_code: Mapped[str] = mapped_column(String(32), default="SENTINEL-SIM", nullable=False)
    is_trusted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Device(Base):
    __tablename__ = "devices"

    device_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    device_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    device_label: Mapped[str] = mapped_column(String(120), nullable=False)
    os_family: Mapped[str] = mapped_column(String(64), default="Android", nullable=False)
    browser_family: Mapped[str] = mapped_column(String(64), default="MobileApp", nullable=False)
    is_trusted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class CustomerProfile(Base):
    __tablename__ = "customer_profiles"

    profile_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), unique=True, nullable=False)
    profile_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    observation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    median_amount_minor: Mapped[int] = mapped_column(BigInteger, default=150_000, nullable=False)
    mad_amount_minor: Mapped[int] = mapped_column(BigInteger, default=50_000, nullable=False)
    typical_hours_json: Mapped[list[int]] = mapped_column(JSON, default=list, nullable=False)
    known_channels_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    last_location: Mapped[str | None] = mapped_column(String(64), nullable=True)
    quality_flag: Mapped[str] = mapped_column(String(32), default="insufficient_history", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ModelVersionRecord(Base):
    __tablename__ = "model_versions"

    model_version: Mapped[str] = mapped_column(String(32), primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    checksum_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    thresholds_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", nullable=False)
    deployed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Transaction(Base):
    __tablename__ = "transactions"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="ck_transaction_amount_pos"),
        Index("ix_transactions_customer_occurred", "customer_id", "occurred_at"),
        Index("ix_transactions_account_occurred", "account_id", "occurred_at"),
    )

    transaction_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    account_id: Mapped[str] = mapped_column(ForeignKey("accounts.account_id", ondelete="CASCADE"), nullable=False, index=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(String(3), default="INR", nullable=False)
    transaction_type: Mapped[str] = mapped_column(String(32), default="debit", nullable=False)
    channel: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(48), default="peer_transfer", nullable=False)
    counterparty_ref_masked: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    location_bucket: Mapped[str | None] = mapped_column(String(64), nullable=True)
    device_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_ip_demo: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False, index=True)
    source_event_id: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    idempotency_payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_event_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    is_simulation: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class AnomalyScore(Base):
    __tablename__ = "anomaly_scores"

    score_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    transaction_id: Mapped[str] = mapped_column(ForeignKey("transactions.transaction_id", ondelete="CASCADE"), nullable=False, index=True)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    isolation_forest_score: Mapped[float] = mapped_column(Float, nullable=False)
    lof_score: Mapped[float] = mapped_column(Float, nullable=False)
    random_forest_score: Mapped[float] = mapped_column(Float, nullable=False)
    statistical_zscore: Mapped[float] = mapped_column(Float, nullable=False)
    combined_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_band: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    reason_codes_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    feature_contributions_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    explanation_text: Mapped[str] = mapped_column(Text, nullable=False)
    customer_explanation_text: Mapped[str] = mapped_column(Text, nullable=False)
    baseline_snapshot_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    scored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    supersedes_score_id: Mapped[str | None] = mapped_column(String(36), nullable=True)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_status_created", "status", "created_at"),)

    alert_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    transaction_id: Mapped[str] = mapped_column(ForeignKey("transactions.transaction_id", ondelete="CASCADE"), nullable=False, index=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    score_id: Mapped[str] = mapped_column(ForeignKey("anomaly_scores.score_id", ondelete="CASCADE"), nullable=False)
    risk_band: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(32), default="ml_engine", nullable=False)
    assigned_analyst_id: Mapped[str | None] = mapped_column(ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True, index=True)
    escalated_to_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Case(Base):
    __tablename__ = "cases"

    case_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_ref: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    priority: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="new", nullable=False, index=True)
    assigned_analyst_id: Mapped[str | None] = mapped_column(ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True, index=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    resolution_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class CaseAlertLink(Base):
    __tablename__ = "case_alert_links"
    __table_args__ = (UniqueConstraint("case_id", "alert_id", name="uq_case_alert"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id", ondelete="CASCADE"), nullable=False, index=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.alert_id", ondelete="CASCADE"), nullable=False, index=True)


class CaseNote(Base):
    __tablename__ = "case_notes"

    note_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id", ondelete="CASCADE"), nullable=False, index=True)
    author_id: Mapped[str] = mapped_column(ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False)
    author_role: Mapped[str] = mapped_column(String(32), nullable=False)
    note_type: Mapped[str] = mapped_column(String(32), default="note", nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ForensicIncident(Base):
    __tablename__ = "forensic_incidents"

    incident_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    incident_ref: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    incident_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="detected", nullable=False, index=True)
    customer_id: Mapped[str | None] = mapped_column(ForeignKey("customers.customer_id", ondelete="SET NULL"), nullable=True, index=True)
    related_transaction_id: Mapped[str | None] = mapped_column(ForeignKey("transactions.transaction_id", ondelete="SET NULL"), nullable=True)
    source_ip_demo: Mapped[str] = mapped_column(String(64), default="203.0.113.50", nullable=False)
    device_ref: Mapped[str] = mapped_column(String(128), default="unknown-device", nullable=False)
    geo_origin: Mapped[str] = mapped_column(String(64), default="IN-MH", nullable=False)
    geo_target: Mapped[str] = mapped_column(String(64), default="SIM-FOREIGN-EU", nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(80), default="TA0006 - Credential Access", nullable=False)
    is_simulation: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    simulation_scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    assigned_investigator_id: Mapped[str | None] = mapped_column(ForeignKey("users.user_id", ondelete="SET NULL"), nullable=True)
    timeline_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    containment_actions_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    report_approved_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class EvidenceRecord(Base):
    __tablename__ = "evidence"

    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    evidence_ref: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    incident_id: Mapped[str | None] = mapped_column(ForeignKey("forensic_incidents.incident_id", ondelete="SET NULL"), nullable=True, index=True)
    case_id: Mapped[str | None] = mapped_column(ForeignKey("cases.case_id", ondelete="SET NULL"), nullable=True, index=True)
    source_event_id: Mapped[str] = mapped_column(String(120), nullable=False)
    collector_id: Mapped[str] = mapped_column(ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    media_type: Mapped[str] = mapped_column(String(80), default="application/json", nullable=False)
    storage_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class CustodyEvent(Base):
    __tablename__ = "custody_events"

    custody_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.evidence_id", ondelete="CASCADE"), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    audit_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    seq_no: Mapped[int] = mapped_column(Integer, unique=True, nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(48), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), default="success", nullable=False)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ip_masked: Mapped[str] = mapped_column(String(64), default="127.0.0.1", nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    pref_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.user_id", ondelete="CASCADE"), unique=True, nullable=False)
    unusual_spending_alerts: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    new_device_alerts: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    security_digest: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    channel_in_app: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class InAppNotification(Base):
    __tablename__ = "in_app_notifications"

    notif_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="info", nullable=False)
    deep_link: Mapped[str] = mapped_column(String(160), default="/", nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    event_key: Mapped[str | None] = mapped_column(String(120), unique=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(64), default="system", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


def next_ref_code(db, column, prefix: str) -> str:
    """Return a collision-free sequential reference (e.g., INC-2026-043) safe after deletions/resets."""
    from sqlalchemy import select

    existing = db.execute(select(column)).scalars().all()
    max_num = 0
    for val in existing:
        if isinstance(val, str) and val.startswith(prefix):
            tail = val[len(prefix) :]
            if tail.isdigit():
                max_num = max(max_num, int(tail))
    return f"{prefix}{max_num + 1:03d}"
