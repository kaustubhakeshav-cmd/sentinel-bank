# SENTINEL BANK – Intelligent Banking Fraud Detection & Cyber Forensics Platform

> **ACADEMIC PROTOTYPE DISCLAIMER:** SENTINEL BANK is an academic cybersecurity and AI/ML prototype built from the `FOREN.pptx` problem statement (*Online Banking Fraud Pattern Analysis: Detecting Abnormal Transactions Using Anomaly Detection Techniques*) and the 90-page SENTINEL BANK Engineering Blueprint. All banking balances, transactions, identities, IP addresses (RFC 5737 TEST-NET), and attack telemetry are **100% synthetic and simulated**. This system does not connect to real banks, process real payments, or execute attacks against external networks. An anomaly score is a signal for human review — never proof of fraud.

## Platform Architecture

SENTINEL BANK connects **four role-specific portals** to **one FastAPI modular monolith**, **one relational database** (PostgreSQL in production/Docker; SQLite supported seamlessly for zero-setup local execution), **one trained hybrid ML engine** (`IsolationForest` primary + `LocalOutlierFactor` + `RandomForestClassifier` + robust MAD statistics), and **one role-scoped WebSocket real-time event bus**:

| Portal | Theme | Role | Core Responsibility |
| :--- | :--- | :--- | :--- |
| **01. Bank Admin Command Centre** | Navy / Electric Cyan | `admin` | Platform governance, RBAC matrix, session revocation, system/DB health, audit explorer, emergency controls |
| **02. Fraud Analyst Intelligence Lab** | Deep Violet / Neon Magenta | `analyst` | Hybrid ML scoring, feature contributions, velocity/time/location/device analysis, case workflow, AI summaries |
| **03. Customer Secure Banking Portal** | Emerald / Teal | `customer` | Personal balance/transactions, TOTP MFA enrollment, active sessions, suspicious reporting, security scorecard |
| **04. Cyber Forensics Investigation Centre** | Graphite Black / Crimson | `forensics` | Live Threat Simulation Lab, attack topology, impossible travel, SHA-256 evidence locker, chain of custody, hash-chained audit verification |

## Quick Start (Local Development)

### 1. Train & Verify the ML Models (50,000+ Transactions)
```bash
make ml-train
```
This verifies synthetic data quality, engineers leakage-safe rolling customer behavioural features, performs a chronological 70/15/15 train/val/test split, trains **Isolation Forest** (primary), **LOF (novelty=True)**, and **Random Forest** (comparison), outputs precision/recall/F1/PR-AUC/FPR metrics, and saves checksummed artifacts + a Model Card under `ml/artifacts/`.

### 2. Run Backend API & Seed Database
```bash
make api-dev
```
Runs Alembic database migrations, seeds the 4 demo roles plus the exact `FOREN.pptx` walkthrough customer (`₹1,000, ₹1,500, ₹2,000, ₹1,200 → ₹80,000`), and launches FastAPI at `http://localhost:8000` (OpenAPI docs at `/docs`).

### 3. Run Frontend Web Application
```bash
make web-dev
```
Launches Vite React + TypeScript at `http://localhost:5173`.

### 4. Run With Docker Compose (PostgreSQL + Redis + API + Web)
```bash
cp .env.example .env
docker compose -f infra/docker-compose.yml up --build
```

### 5. Run Full Test & Security Suite
```bash
make test
```

## Security & Governance References
- **OWASP ASVS 5.0.0** traceability checklist (`docs/THREAT_MODEL.md`)
- **NIST AI Risk Management Framework (AI RMF)** model card & human-in-the-loop controls (`docs/MODEL_CARD.md`)
- **Argon2id** password hashing, **TOTP MFA**, **rotating refresh tokens**, **server-side RBAC + resource ownership checks**, **hash-chained audit logs**, and **SHA-256 forensic evidence chain-of-custody**.
