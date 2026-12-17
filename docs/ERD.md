# SENTINEL BANK — Database Entity Relationship Diagram (ERD)

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : holds
    USERS ||--o{ USER_ROLES : assigned
    USERS ||--o| CUSTOMERS : owns
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    CUSTOMERS ||--o{ ACCOUNTS : owns
    CUSTOMERS ||--o{ BENEFICIARIES : trusts
    CUSTOMERS ||--o{ DEVICES : registers
    CUSTOMERS ||--|| CUSTOMER_PROFILES : summarized_by
    ACCOUNTS ||--o{ TRANSACTIONS : records
    TRANSACTIONS ||--o{ ANOMALY_SCORES : evaluated_by
    TRANSACTIONS ||--o{ ALERTS : triggers
    ANOMALY_SCORES ||--o{ ALERTS : justifies
    CASES ||--o{ CASE_ALERT_LINKS : groups
    ALERTS ||--o{ CASE_ALERT_LINKS : linked_to
    CASES ||--o{ CASE_NOTES : documents
    FORENSIC_INCIDENTS ||--o{ EVIDENCE : preserves
    EVIDENCE ||--o{ CUSTODY_EVENTS : tracks
    AUDIT_EVENTS }o--|| AUDIT_EVENTS : hash_chains
```

## Integrity & Financial Rules
- **Financial Amounts:** Stored strictly as integer minor units (`amount_minor BIGINT > 0`, `balance_minor BIGINT >= 0`), never binary floats.
- **Idempotency:** `transactions.source_event_id` is `UNIQUE`, paired with `idempotency_payload_hash`. Retries with identical payloads return the original receipt; conflicting payloads return `409 Conflict`.
- **Immutable Scores:** `anomaly_scores` rows are never overwritten; rescoring links via `supersedes_score_id`.
- **Optimistic Concurrency:** `cases.version` increments on every workflow transition to prevent silent concurrent analyst overwrites.
- **Hash-Chained Audit:** `audit_events` maintains monotonic `seq_no`, `prev_hash`, and `entry_hash` verifiable via `/api/v1/forensics/audit-verify`.
