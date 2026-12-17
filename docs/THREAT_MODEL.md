# SENTINEL BANK — Cybersecurity Threat Model & OWASP ASVS 5.0.0 Matrix

> **Disclaimer:** SENTINEL BANK is designed and tested against selected OWASP ASVS 5.0.0 verification controls for an academic prototype. It does not constitute formal certification.

## 1. Threat Register

| Threat | Target Asset | Mitigation Implemented | Residual Risk / Academic Limitation |
| :--- | :--- | :--- | :--- |
| **Credential Stuffing / Brute Force** | User accounts | Sliding-window IP+user rate limits (`rate_limiter`), 5-attempt temporary lockout, Argon2id hashing | In-memory limiter resets on restart unless Redis is attached |
| **Session Hijacking / Refresh Replay** | Active sessions | Short-lived 15m JWT access tokens, SHA-256 refresh hashes, rotation + reuse detection revoking session | Local dev defaults to `COOKIE_SECURE=false` over HTTP localhost |
| **Horizontal / Vertical Privilege Escalation (IDOR)** | Customer accounts, Admin/Forensics APIs | Server-side `require_capability` + strict `principal.customer_id` filtering returning `404` on foreign IDs | Tested via automated pytest RBAC suite |
| **SQL Injection / Mass Assignment** | PostgreSQL/SQLite | Parameterized SQLAlchemy ORM queries + strict Pydantic v2 input schemas | None on ORM path |
| **CSV Formula Injection** | Analyst case exports | Neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r` cells with `'` prefix | Applies to exported case CSVs |
| **Evidence Tampering** | Forensic vault files | Stored outside web root, SHA-256 verified on verify/download, `CustodyEvent` ledger | Host root access could alter both DB & disk; export manifests externally in prod |
| **Prompt Injection / Data Exfiltration via AI** | Customer & case data | Regex injection blocklist, `<<<UNTRUSTED_RECORD_DATA>>>` isolation, permission-checked bundle only | External LLM quality varies if enabled |
| **Baseline Poisoning** | Customer behavioural profiles | Unresolved/high-risk transactions excluded from rolling baseline updates | Requires analyst adjudication hygiene |

## 2. Selected OWASP ASVS 5.0.0 Traceability Matrix

| Control Area | Requirement Summary | Verification Evidence |
| :--- | :--- | :--- |
| **V2 Authentication** | Argon2id password storage; rate-limited login; encrypted TOTP secrets & hashed single-use recovery codes | `app/core/security.py`, `tests/test_security_and_rbac.py` |
| **V3 Session Management** | Server-side session table with revocation (`sessions.is_revoked`), refresh rotation, reuse detection | `app/domains/auth/router.py`, `tests/test_security_and_rbac.py` |
| **V4 Access Control** | Deny-by-default capability RBAC (`require_capability`), customer ownership enforcement, last-admin protection | `app/core/rbac.py`, `app/core/deps.py`, `tests/test_security_and_rbac.py` |
| **V5 Validation** | Pydantic field bounds, upload MIME/2MB size checks, explicit case state machine transitions | `app/domains/transactions/router.py`, `app/domains/analyst/router.py` |
| **V7 Error & Logging** | Security headers (`nosniff`, `DENY`, `no-store`), redacted audit metadata, hash-chained audit verification | `app/main.py`, `app/db/audit.py` |
