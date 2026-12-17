# SENTINEL BANK — System Architecture & Boundaries

> **Academic Prototype Boundary:** SENTINEL BANK operates solely on synthetic transaction records and deterministic simulated cyber telemetry. It does not connect to live core banking rails, payment switches, or external networks.

## 1. Modular Monolith Architecture

```mermaid
flowchart LR
    Web["React + TS + Tailwind + Framer Motion + Recharts<br/>4 Role Portals + Unified Login"] -->|REST /api/v1 + Cookies/JWT| API["FastAPI Modular Monolith"]
    Web -->|WS /ws/stream| WS["Role-Scoped WebSocket Event Bus"]
    API --> Auth["Auth / Argon2id / TOTP MFA / RBAC"]
    API --> Ingest["Idempotent Transaction Ingestion"]
    Ingest --> ML["Hybrid ML Service<br/>(IsolationForest + LOF + RF + MAD)"]
    API --> Cases["Analyst Cases & AI Drafts"]
    API --> Forensics["Cyber Forensics & Threat Sim Lab"]
    API --> DB[(PostgreSQL 16 / SQLite Dev)]
    API --> Redis[(Redis 7 Optional Rate Limit)]
    Forensics --> Vault["SHA-256 Evidence Vault<br/>(Outside Web Root)"]
    API --> WS
```

## 2. Data Classification & System Boundaries

| Data Category | Examples | Storage & Protection | Exposure Rules |
| :--- | :--- | :--- | :--- |
| **Credentials & MFA** | Passwords, TOTP seeds, recovery codes | Argon2id hashes; HMAC-authenticated encrypted TOTP; SHA-256 recovery hashes | Never returned in API responses or logs |
| **Session & Refresh Tokens** | `SessionRecord`, refresh token hashes | SHA-256 hash stored server-side; HttpOnly/SameSite cookies + rotation | Reuse triggers immediate session revocation |
| **Synthetic Financial Records** | `accounts`, `transactions`, `beneficiaries` | Integer minor units (`amount_minor` BIGINT), masked counterparties | Customers see ONLY their own records |
| **ML Scores & Baselines** | `anomaly_scores`, `customer_profiles` | Immutable scoring records (`supersedes_score_id` chain) | Annotated as deviation signal, not proof of fraud |
| **Forensic Evidence** | Raw telemetry JSON snapshots | Vault directory outside web root + SHA-256 + `custody_events` | Verified on read/export; role-gated |
| **Audit Events** | `audit_events` | Application append-only hash chain (`prev_hash -> entry_hash`) | Sensitive metadata keys redacted |

## 3. Apache Kafka Scale Path
In the academic prototype, transaction ingestion invokes the ML scoring service inline asynchronously and fans out over the in-memory/Redis-compatible WebSocket `RealtimeEventBus`. For multi-consumer enterprise scale, the `ingest_and_score_transaction` boundary cleanly decouples into versioned Kafka topics:
- `transaction.raw` → `transaction.normalized` → `transaction.scored` → `alert.created` / `incident.telemetry`.
