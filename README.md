# NEXUS — CloudSecOps Command Center

**Enterprise Cloud Security Operations Platform**

NEXUS is a cloud security operations platform built to centralize asset visibility, vulnerability prioritization, threat management, incident response, compliance tracking, and risk workflows.

> **Current stage:** Foundation / v0.1.0. The platform has a working FastAPI backend, a React dashboard, PostgreSQL support, initial JWT authentication, automated tests, and a GitHub Actions CI workflow. Cloud-provider integrations and live cloud telemetry are not connected yet.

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
│   ├── tests/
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

## Health checks

- `GET /api/health` is the liveness endpoint. It confirms that the API process can respond.
- `GET /api/health/ready` checks database connectivity with a lightweight query. It returns HTTP 200 when the database is reachable and HTTP 503 when it is unavailable.

These endpoints serve different operational purposes: a live process is not necessarily ready to serve requests that depend on the database.

## Continuous integration

The GitHub Actions workflow runs backend tests and the frontend production build on pushes to the configured development branches and on pull requests targeting `main`. CI uses an isolated SQLite database and a CI-only JWT secret; these values are not production credentials.

## Data, integrations, and security boundaries

- The overview endpoint currently returns static demonstration metrics. They are not live cloud telemetry and must not be interpreted as a real security assessment.
- The application includes database-backed records and initial JWT authentication. Production identity integration, expanded authorization controls, and operational hardening remain areas for continued development.
- No AWS account is currently connected. Cloud discovery, provider-native threat feeds, and live cloud posture assessment must not be represented as active integrations.
- Database tables are currently initialized from SQLAlchemy metadata at application startup. A versioned migration workflow has not yet been introduced; schema evolution needs a controlled migration strategy before production changes.
- Never commit cloud credentials, API keys, passwords, private keys, database URLs, or real customer data. Store secrets in deployment environment settings and use non-sensitive examples in documentation.

## Roadmap

- [x] Initialize repository and application structure
- [x] Build the command-center dashboard interface
- [x] Implement FastAPI modules and database persistence foundation
- [x] Add initial JWT authentication endpoints
- [x] Add automated backend tests for risk and incident workflows
- [x] Add backend tests for database readiness behavior
- [x] Add GitHub Actions CI for backend tests and frontend build
- [ ] Introduce versioned database migrations
- [ ] Expand role-based authorization and security testing
- [ ] Add structured application logging and operational metrics
- [ ] Integrate AWS safely using least-privilege access
- [ ] Add cloud-native asset discovery and verified telemetry sources
- [ ] Expand compliance evidence and reporting workflows

---

NEXUS is an evolving engineering project. Capabilities, integrations, and operational guarantees are documented as they become implemented and verified.
