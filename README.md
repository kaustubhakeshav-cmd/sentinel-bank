<div align="center">

# 🛡️ SENTINEL BANK
### Online Banking Fraud Pattern Analysis & Cyber Forensics Platform

[![React](https://img.shields.io/badge/React-18.3-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.5+-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![OWASP ASVS](https://img.shields.io/badge/OWASP_ASVS-5.0.0_Aligned-000000?style=for-the-badge&logo=owasp&logoColor=white)](https://asvs.owasp.org/)
[![Tests](https://img.shields.io/badge/Pytest-16%2F16_Passing-2EA44F?style=for-the-badge&logo=pytest&logoColor=white)](#automated-verification--security-testing)

*A full-stack cybersecurity, real-time anomaly detection, and digital forensics platform built to learn per-customer behavioural baselines, surface explainable fraud signals, and preserve cryptographically verifiable evidence.*

</div>

---

> **⚠️ Academic Prototype Notice:** All account balances (stored in integer minor units), customer profiles, RFC 5737 TEST-NET IP indicators (`198.51.100.x`, `203.0.113.x`), and cyberattack simulations are synthetic. In alignment with **NIST AI RMF 1.0**, anomaly scores act strictly as explainable signals for human-in-the-loop review—never as autonomous proof of fraud.

---

## 🏗️ System Architecture

SENTINEL BANK uses a **FastAPI Modular Monolith** backed by **26 normalized relational tables** (PostgreSQL 16 / SQLite), a **SHA-256 checksummed ML artifact registry**, an **out-of-web-root Forensic Evidence Vault**, and **role-scoped WebSockets** (`/ws/stream`).

```mermaid
flowchart TB
    subgraph Portals ["4 Role-Specific React 18 + TypeScript Portals"]
        direction LR
        P1["🏦 Bank Admin<br/>Command Centre"]
        P2["🔍 Fraud Analyst<br/>Intelligence Lab"]
        P3["💳 Customer<br/>Secure Banking"]
        P4["🚨 Cyber Forensics<br/>Investigation Centre"]
    end

    subgraph API ["FastAPI Modular Monolith (/api/v1)"]
        MW["Security Middleware: Argon2id · Rotating JWT · TOTP MFA · Server-Side RBAC · Rate Limiter"]
        M1["Idempotent Ingestion<br/>Source Hash + Rollback"]
        M2["Hybrid ML Service<br/>IF + LOF + RF + MAD"]
        M3["Cases & AI Assist<br/>Optimistic Lock + Citations"]
        M4["Threat Sim & Forensics<br/>5 Scenarios + Custody"]
        MW --> M1 & M2 & M3 & M4
        M1 --> M2
    end

    subgraph Storage ["Persistence, Artifacts & Real-Time Bus"]
        direction LR
        DB[("PostgreSQL / SQLite<br/>26 Normalized Tables")]
        ML[("ML Artifacts<br/>SHA-256 Verified")]
        EV[("Evidence Vault<br/>Outside Web Root")]
        WS["WebSocket Bus<br/>Role & Owner Scoped"]
    end

    P1 & P2 & P3 & P4 -->|REST + WS| MW
    M1 & M3 --> DB
    M2 --> ML
    M4 --> EV
    M4 --> WS
    WS -.->|Live Telemetry| Portals
```

---

## 🖥️ Four Connected Role-Specific Portals (80 Operational Features)

Click any portal below to explore its backend-connected capabilities:

<details>
<summary><b>01. Bank Admin — Command Centre</b> (Navy / Electric Cyan)</summary>

* Executive telemetry dashboard with selectable windows (`1h`, `24h`, `7d`, `30d`) and live WebSocket transaction feed.
* Live **RBAC capability matrix editor**, staff account governance, and customer status controls.
* Failed-authentication monitoring, **server-side session revocation**, MFA enforcement toggles, and suspicious IP watchlist.
* Live API/DB health telemetry, ML model deployment status & reload controls, searchable hash-chained audit logs, and emergency circuit-breakers (pause ingestion / read-only mode).

</details>

<details>
<summary><b>02. Fraud Analyst — Intelligence Lab</b> (Deep Violet / Neon Magenta)</summary>

* Split-pane transaction investigation workbench with multi-parameter server-side filters (risk band, channel, min amount).
* Side-by-side multi-model scoring (**Isolation Forest** vs. **LOF**, **Random Forest**, and **Robust MAD**).
* **Perturbation-based feature attribution charts**, customer behavioural baselines, and `5m` / `1h` / `24h` velocity metrics.
* Case lifecycle management with **optimistic concurrency locking**, false-positive adjudication, citation-grounded AI investigation summaries, and formula-safe CSV/JSON exports.

</details>

<details>
<summary><b>03. Customer — Secure Banking Portal</b> (Emerald / Teal)</summary>

* Simulated account dashboard with integer-minor-unit balances, category spending breakdown, and interactive payment simulator with **live ML scoring**.
* One-click **Confirm Mine** / **Report Suspicious** verification workflow on flagged transfers.
* **TOTP MFA enrollment** with SHA-256 hashed single-use recovery codes and active device/session revocation.
* Trusted beneficiary management, customizable daily/alert spending limits, live security scorecard, phishing awareness quiz, and a constrained AI security assistant.

</details>

<details>
<summary><b>04. Cyber Forensics — Investigation Centre</b> (Graphite Black / Crimson)</summary>

* **Deterministic Threat Simulation Lab** with 5 local replay scenarios (*Credential Stuffing*, *Account Takeover*, *Burst Velocity*, *Impossible Travel*, *Phishing Transfer*) + one-click disposable `SIM-RUN-*` reset.
* Interactive **SVG Attack Entity Topology Graph** (`IP ↔ Device ↔ Customer ↔ Incident`), **Impossible Travel Geo-Map**, and **MITRE ATT&CK** intelligence.
* **Out-of-web-root Evidence Vault** with SHA-256 integrity verification, unbroken chain-of-custody ledger, cryptographic audit hash-chain verifier, and Section 110 forensic reports with investigator sign-off.

</details>

---

## 🤖 Hybrid ML Pipeline & Evaluation Results

Transactions are enriched via a **leakage-safe causal feature pipeline** (`CustomerRollingState`, schema `v1.0.0`) using only strictly prior trusted transactions ($t_j < t_i$) to prevent future-data leakage and baseline poisoning.

### Weighted Hybrid Risk Index
$$S_{\text{combined}} = \text{clip}\big(0.50\,S_{\text{IF}} + 0.15\,S_{\text{LOF}} + 0.20\,S_{\text{RF}} + 0.15\,S_{\text{Stat}},\; 0,\; 1\big)$$

### Held-Out Chronological Test Partition ($n = 7,500$, Positives $= 214$)
Trained on a chronological **70 / 15 / 15** split of **50,000** multi-scenario synthetic transactions across 450 customer cohorts:

| Model | Mode | Precision | Recall | F1-Score | PR-AUC | ROC-AUC | FPR |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest (Primary)** | Unsupervised | **0.8565** | **0.8925** | **0.8741** | **0.9474** | **0.9987** | **0.004392** |
| **Local Outlier Factor** | Semi-supervised (`novelty=True`) | 0.3333 | 0.6075 | 0.4305 | 0.5907 | 0.9411 | 0.035685 |
| **Random Forest** | Supervised (Comparison) | 1.0000 | 0.9626 | 0.9810 | 1.0000 | 1.0000 | 0.000000 |
| **Statistical MAD Baseline** | Statistical | 0.9119 | 0.9673 | 0.9388 | 0.9814 | 0.9995 | 0.002745 |

<details>
<summary><b>📊 View the 18 Engineered Causal Behavioural Features (Schema v1.0.0)</b></summary>

| Category | Features | Signal Captured |
| :--- | :--- | :--- |
| **Amount Scale** | `log1p_amount`, `amount_to_customer_median_ratio`, `robust_amount_zscore` | Deviation from customer's rolling median & MAD scale |
| **Velocity Windows** | `tx_count_5m`, `tx_count_1h`, `tx_count_24h`, `amount_sum_1h_log1p`, `seconds_since_last_tx_log1p` | Rapid automated burst transfers & compressed gaps |
| **Temporal Habits** | `hour_sin`, `hour_cos`, `is_unusual_hour`, `is_weekend` | Cyclical UTC hour encoding & off-peak night deviations |
| **Context & Novelty** | `device_novelty`, `channel_novelty`, `location_deviation`, `location_missing`, `is_new_beneficiary` | Unseen devices, channels, region jumps, and new payees |
| **History Maturity** | `history_tx_count_log1p` | Flags sparse customer baselines (`< 5` prior records) |

</details>

---

## 🔐 Cybersecurity & Responsible AI Controls

* **Authentication & Access Control:** Argon2id password hashing, HMAC-SHA256 encrypted TOTP seeds, rotating refresh tokens with stale-token reuse revocation, server-side RBAC (`require_capability`), and strict IDOR protection (`404` on foreign customer IDs).
* **Tamper-Evident Forensics:** Append-only SHA-256 hash-chained `audit_events` ledger + out-of-web-root evidence snapshots verified on every read and export.
* **Prompt-Injection-Safe AI Assistant:** Wraps permission-checked records in `<<<UNTRUSTED_RECORD_DATA>>>` delimiters, blocks instruction-override attempts, cites internal record IDs, and falls back deterministically offline without external LLM keys.

---

## 🛠️ Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, Framer Motion, Recharts, Lucide React |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, WebSockets |
| **Database & Cache** | PostgreSQL 16 (Docker), SQLite (Local Dev), SQLAlchemy 2.0, Alembic, Redis 7 |
| **Machine Learning** | Scikit-learn, Pandas, NumPy, Joblib |
| **Security & QA** | Argon2-cffi, PyJWT, PyOTP, Pytest, Ruff |

---

## ✅ Automated Verification & Security Testing

Static analysis (`ruff check`) passes with **zero errors**, and all **16/16** automated tests pass in `35.42s`:

* `tests/test_ml_pipeline.py` (**4/4**): Dataset deduplication, strict causal feature isolation, reference INR 80,000 outlier flagging, and graceful `scoring_unavailable` fallback.
* `tests/test_security_and_rbac.py` (**7/7**): Vertical privilege escalation blocking (`403`), cross-customer IDOR blocking (`404`), refresh-token reuse revocation, TOTP MFA lifecycle, AI prompt-injection rejection (`400`), and CSV formula-injection neutralization.
* `tests/test_end_to_end_flows.py` (**5/5**): Idempotent ingestion replay vs. `409` conflict, optimistic case concurrency, Threat Simulation Lab + SHA-256 vault tamper detection + audit hash-chain verification, and WebSocket auth.

-----
