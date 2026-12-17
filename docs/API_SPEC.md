# SENTINEL BANK — API Contract & RBAC Capability Matrix

## 1. Role-Permission Matrix

| Role | Core Capabilities |
| :--- | :--- |
| `admin` | `user.read`, `user.manage`, `role.manage`, `session.read`, `session.revoke`, `system.health`, `system.configure`, `audit.read`, `model.read`, `model.deploy`, `transaction.read.all`, `transaction.ingest`, `alert.read` |
| `analyst` | `transaction.read.all`, `transaction.ingest`, `detection.score`, `alert.read`, `alert.assign`, `case.create`, `case.read`, `case.update`, `case.note`, `case.export`, `customer.profile.read`, `model.read`, `ai.assist.analyst` |
| `customer` | `transaction.read.own`, `transaction.create.own`, `account.read.own`, `account.manage.own`, `alert.report.own`, `session.read.own`, `session.revoke.own`, `mfa.manage.own`, `ai.assist.customer` |
| `forensics` | `incident.read`, `incident.manage`, `evidence.collect`, `evidence.read`, `evidence.export`, `simulation.run`, `audit.read`, `audit.verify`, `transaction.read.all`, `alert.read`, `threat_intel.read`, `ai.assist.forensics` |

## 2. Primary API Domain Families (`/api/v1`)
- `/api/v1/health/*`: `GET /live`, `GET /ready`
- `/api/v1/auth/*`: `POST /login`, `POST /mfa/verify-login`, `POST /refresh`, `POST /logout`, `GET /me`, `POST /mfa/enroll`, `POST /mfa/confirm`, `POST /mfa/disable`, `GET /sessions`, `DELETE /sessions/{id}`, `POST /recovery-request`
- `/api/v1/transactions/*`: `POST /ingest`, `POST /csv-preview`, `POST /csv-import`, `GET /foren-walkthrough`, `GET /`, `GET /{id}`
- `/api/v1/customer/*`: `GET /overview`, `POST /transfer`, `POST /transactions/{id}/confirm`, `POST /transactions/{id}/report-suspicious`, `POST /protection-request`, `GET/POST/DELETE /beneficiaries`, `PATCH /limits`, `GET /login-history`, `GET/PATCH /notifications`, `GET /phishing-quiz`
- `/api/v1/analyst/*`: `GET /dashboard`, `GET /alerts`, `POST /alerts/{id}/assign`, `GET /customers/{id}/profile`, `GET/POST /cases`, `GET/PATCH /cases/{id}`, `POST /cases/{id}/notes`, `GET /cases/{id}/export`
- `/api/v1/forensics/*`: `GET /dashboard`, `GET /incidents`, `PATCH /incidents/{id}`, `POST /incidents/{id}/approve-report`, `GET /incidents/{id}/report`, `POST/GET /evidence`, `GET /evidence/{id}/verify`, `GET /evidence/{id}/download`, `GET /audit-verify`, `POST /simulate`, `POST /simulate/reset`
- `/api/v1/admin/*`: `GET /overview`, `GET/POST /users`, `PATCH /users/{id}/role`, `PATCH /users/{id}/status`, `GET/PUT /rbac-matrix`, `GET/DELETE /sessions`, `GET /logins`, `GET/POST /suspicious-ips`, `GET/POST /models`, `GET/PUT /settings`, `GET /audit`, `GET/PATCH /customers`
- `/api/v1/ai/assist` & `WS /ws/stream`
