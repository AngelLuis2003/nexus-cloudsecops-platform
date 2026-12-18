# NEXUS — CloudSecOps Command Center

**Enterprise Cloud Security Operations Platform**

NEXUS is a cloud security operations platform built to centralize asset visibility, vulnerability prioritization, threat management, incident response, compliance tracking, and risk workflows.

> **Current stage:** Foundation / v0.1.0. The platform has a working FastAPI backend, a React dashboard, PostgreSQL support, initial JWT authentication, automated tests, GitHub Actions CI, and an initial Alembic migration validated against temporary SQLite. Cloud-provider integrations and live cloud telemetry are not connected yet.

## Product vision

Build a security operations application with six connected capabilities:

1. **Cloud Asset Inventory** — organize and assess cloud resources.
2. **Vulnerability Management** — track findings and prioritize remediation.
3. **Threat Management** — manage threat records and security detections.
4. **Incident Response** — investigate, update, and document security incidents.
5. **Compliance Center** — track control implementation and evidence.
6. **Risk Management** — correlate exposure, vulnerabilities, and threats; manage risk treatment cases and activity history.

## Technology

- **Frontend:** React, TypeScript, Vite
- **Backend:** Python, FastAPI, Pydantic
- **ORM and persistence:** SQLAlchemy 2.x, PostgreSQL (deployment), SQLite (local/test fallback)
- **Migrations:** Alembic; initial schema migration tested against isolated SQLite
- **Authentication:** JWT-based login foundation
- **Testing:** pytest, FastAPI TestClient, HTTPX
- **CI:** GitHub Actions
- **Deployment:** Vercel (frontend), Render (API and PostgreSQL)

## Repository structure

```text
.
├── .github/
│   └── workflows/
│       └── ci.yml
├── backend/
│   ├── app/
│   │   ├── routers/
│   │   ├── database.py
│   │   └── main.py
│   ├── migrations/
│   │   └── versions/
│   ├── tests/
│   ├── alembic.ini
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   ├── package.json
│   ├── tsconfig.json
│   └── vite.config.ts
├── docker-compose.yml
└── README.md
```

## Run locally

### 1. Start the API

From the repository root:

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Without a `DATABASE_URL`, the backend uses an in-memory SQLite database for local development. To use PostgreSQL, provide a SQLAlchemy-compatible `DATABASE_URL` through the environment. Never commit database credentials.

- API liveness: http://localhost:8000/api/health
- API readiness: http://localhost:8000/api/health/ready
- Interactive API documentation: http://localhost:8000/docs

### 2. Start the frontend

In a second terminal, from the repository root:

```bash
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite (normally http://localhost:5173).

### 3. Run backend tests

From the `backend` directory, with the virtual environment activated:

```bash
pytest -q
```

### 4. Run the frontend production build

From the `frontend` directory:

```bash
npm install
npm run build
```

## Database migrations

Alembic is configured under `backend/alembic.ini`, with migration scripts in `backend/migrations/versions`. The initial migration represents the current `nexus_records` and `nexus_users` schema. CI validates that this migration can build the expected schema in an isolated temporary SQLite database.

For a new, empty database, run from the `backend` directory after configuring the intended `DATABASE_URL`:

```bash
alembic upgrade head
```

**Existing deployment databases require a separate baseline procedure.** The application currently calls SQLAlchemy `create_all()` during startup, and the deployed database may already contain these tables and user data. Do not run `alembic upgrade head` against that existing database until its schema has been inspected, a verified backup exists, and the baseline has been explicitly stamped at the correct revision. Stamping records the migration baseline; it does not create or validate tables. No migration is automatically run at application startup.

The initial migration has been validated on SQLite in CI; a PostgreSQL migration rehearsal and production rollout have not yet been completed.

## API authentication and access control

All NEXUS business-data endpoints under `/api/v1` require a valid JWT bearer
token, including inventory, vulnerability, threat, incident, compliance, risk,
risk-correlation, overview, and audit-event reads and writes. The health and
readiness probes remain public, as does the login endpoint. The authorization policy defines three roles with server-enforced module-level permissions. Administrators have full access. Analysts can read all operational modules and write incident, risk-case, threat, and vulnerability records, but cannot modify compliance assessments. Viewers have read-only access across business modules. User administration and operational metrics remain administrator-only. Unknown role values fail closed. Each business router checks its own module policy; frontend navigation is not treated as a security boundary.

The frontend presents a sign-in gate, validates an existing session through
`GET /api/v1/auth/me`, and attaches the bearer token to API requests. The
access token is held in browser `sessionStorage` and is cleared on sign-out or
when the API rejects the session. Tokens expire after 30 minutes. Use HTTPS
for all deployed traffic and keep `JWT_SECRET_KEY`, `NEXUS_ADMIN_EMAIL`, and
`NEXUS_ADMIN_PASSWORD` only in the backend deployment environment.

Audit events store the authenticated account email as the actor. Newly appended events can be signed with HMAC-SHA256 and linked in a sequential SHA-256 hash chain when `AUDIT_SIGNING_KEY` is configured. The administrator-only integrity report verifies event signatures and chain continuity. Legacy unsigned events remain unchanged and are reported separately.

The chain detects content changes, internal gaps, and reordering among retained chain entries. A database-only chain cannot prove deletion of its newest tail, database rollback, or compromise of the application and signing key. An independently controlled immutable log destination remains future hardening work. Administrators can export a portable signed checkpoint with `GET /api/v1/audit-events/integrity/checkpoint` and later compare it with the current chain using `POST /api/v1/audit-events/integrity/checkpoint/verify`. The exported JSON must be retained outside the NEXUS database (for example, in a separately controlled offline location); generating it does not itself create an external backup or immutable log. The checkpoint uses the configured audit signing key, so compromise of that key remains outside this protection.

## Audit trail

NEXUS exposes a persisted, read-only audit event feed at `GET /api/v1/audit-events`.
Events are appended in the same database transaction as supported incident, threat,
risk-case, vulnerability, compliance, and administrator-managed identity mutations. The endpoint supports a module filter and a
bounded result limit (`1..500`). Evidence text, response notes, treatment plans,
and analyst notes are not copied into audit event payloads; the event records only
whether those text fields changed. Supported mutation events identify the
authenticated account by email. The feed is an application audit history, not a
tamper-proof external logging service.

## Health checks

- `GET /api/health` is the liveness endpoint. It confirms that the API process can respond.
- `GET /api/health/ready` checks database connectivity with a lightweight query. It returns HTTP 200 when the database is reachable and HTTP 503 when it is unavailable.

These endpoints serve different operational purposes: a live process is not necessarily ready to serve requests that depend on the database.

## Continuous integration

The GitHub Actions workflow runs backend tests and the frontend production build on pushes to the configured development branches and on pull requests targeting `main`. CI uses an isolated SQLite database and a CI-only JWT secret; these values are not production credentials.

## Data, integrations, and security boundaries

- The Overview dashboard derives its security-posture metrics from persisted NEXUS application records. These include illustrative assessment data and are not live cloud telemetry or a verified assessment of an AWS account.
- The application includes database-backed records and initial JWT authentication. Production identity integration, expanded authorization controls, and operational hardening remain areas for continued development.
- No AWS account is currently connected. Cloud discovery, provider-native threat feeds, and live cloud posture assessment must not be represented as active integrations.
- Never commit cloud credentials, API keys, passwords, private keys, database URLs, or real customer data. Store secrets in deployment environment settings and use non-sensitive examples in documentation.

## Roadmap

- [x] Initialize repository and application structure
- [x] Build the command-center dashboard interface
- [x] Implement FastAPI modules and database persistence foundation
- [x] Add initial JWT authentication endpoints
- [x] Add automated backend tests for risk and incident workflows
- [x] Add backend tests for database readiness behavior
- [x] Add GitHub Actions CI for backend tests and frontend build
- [x] Add Alembic configuration and initial schema migration with SQLite CI coverage
- [ ] Rehearse migration against PostgreSQL and safely baseline the existing deployment
- [ ] Remove runtime schema creation after migration rollout is verified
- [x] Add baseline role-based authorization (admin, analyst, viewer) and read-only viewer enforcement
- [x] Add administrator user management and baseline account lifecycle controls\n- [x] Add least-privilege per-module permissions for business APIs
- [x] Add structured application logging and operational metrics
- [ ] Integrate AWS safely using least-privilege access
- [ ] Add cloud-native asset discovery and verified telemetry sources
- [ ] Expand compliance evidence and reporting workflows

---

NEXUS is an evolving engineering project. Capabilities, integrations, and operational guarantees are documented as they become implemented and verified.


## Administrator user management

The User management workspace is visible only to administrator accounts. Administrators can create accounts with a minimum 12-character password, assign the `admin`, `analyst`, or `viewer` role, and enable or disable accounts. Account creation and access changes are recorded in the persisted audit trail under the `identity` module. API authorization is enforced server-side; hiding the navigation item is only a usability measure. The API prevents administrators from disabling or demoting their own account and protects the last active administrator from being demoted or disabled. User deletion and password-reset workflows are intentionally not included in this baseline.


## Operational observability

The API emits structured JSON access logs for each HTTP request, including a generated request ID, method, matched route template, response status, and elapsed time. It deliberately excludes authorization headers, cookies, request bodies, and query-string values. The response includes the same `X-Request-ID` for correlation.

Administrators can retrieve process-local operational metrics from `GET /api/v1/operations/metrics`: total requests, response status counts, a bounded recent latency sample, average latency, p95 latency, and process uptime. The endpoint is restricted to administrator accounts. Metrics are held in memory, reset when the process restarts, and are not aggregated across multiple API instances; they are operational diagnostics, not a durable monitoring or billing source.


The administrator-only Operations metrics workspace presents the API metrics endpoint in the frontend, including request totals, recent latency sample size, average and p95 latency, HTTP response-code distribution, and process uptime. The values remain process-local diagnostics and are not durable or aggregated across instances.


## Audit event integrity verification

NEXUS signs newly appended audit events with HMAC-SHA256 and links them into a sequential hash chain when the dedicated signing key is configured. Configure a dedicated `AUDIT_SIGNING_KEY` in the backend hosting environment (Render), using at least 32 bytes of high-entropy random data. Keep this key separate from `JWT_SECRET_KEY`; never commit it to Git or expose it to the frontend. Keep the same key across deploys and backups. If the key is absent, previously signed events are reported as unverifiable. Replacing it with a different non-empty key makes prior signatures fail verification; do not rotate it without a migration design that retains the old key for verification.

If `AUDIT_SIGNING_KEY` is absent or shorter than 32 bytes, normal application writes continue and new audit events are stored unsigned. The administrator integrity report marks these as unsigned/partial. If signed events exist but the key is unavailable, the report says verification is unavailable rather than falsely declaring tampering. Existing historical unsigned events remain readable and are never represented as verified.

This control detects changes to the content of signed events. HMAC alone does not prove that records were never deleted, reordered, rolled back, or that the application and signing key were never compromised. Independent immutable/off-site log storage is a separate control.
