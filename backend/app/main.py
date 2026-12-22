import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError

from app.database import SessionLocal, StoredRecord, engine, initialize_database
from app.audit import initialize_audit_chain
from app.security import require_module_access
from app.routers.audit import router as audit_router
from app.routers.auth import bootstrap_admin, router as auth_router
from app.routers.assets import router as assets_router, seed_assets
from app.routers.vulnerabilities import (
    router as vulnerabilities_router,
    seed_vulnerabilities,
)
from app.routers.threats import router as threats_router, seed_threats
from app.routers.incidents import router as incidents_router, seed_incidents
from app.routers.compliance import router as compliance_router, seed_compliance
from app.routers.risk_correlation import router as risk_correlation_router
from app.routers.risk_management import router as risk_management_router
from app.routers.users import router as users_router
from app.routers.observability import observe_request, router as operations_router
from app.routers.ai_assistant import router as ai_assistant_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()

    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))

    print(f"NEXUS_DATABASE_CHECK_OK dialect={engine.dialect.name}", flush=True)

    with SessionLocal() as db:
        bootstrap_admin(db)
        seed_assets(db)
        seed_incidents(db)
        seed_compliance(db)
        seed_threats(db)
        seed_vulnerabilities(db)
        if initialize_audit_chain(db):
            print("NEXUS_AUDIT_CHAIN_INITIALIZED", flush=True)

    yield


app = FastAPI(
    title="NEXUS CloudSecOps API",
    description="Cloud security operations platform API.",
    version="0.1.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Apply baseline browser security headers to every API response."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), geolocation=(), microphone=()",
    )
    return response


app.middleware("http")(observe_request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.getenv("FRONTEND_URL", "http://localhost:5173").split(",")
        if origin.strip()
    ],
    # Permit only this Vercel project's preview hosts. Preview deployments use
    # unique generated hostnames, so a fixed FRONTEND_URL alone cannot cover them.
    allow_origin_regex=r"^https://nexus-cloudsecops-platform(?:-[a-z0-9-]+)?-angelluis2003\.vercel\.app$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["*"],
)

app.include_router(audit_router)
app.include_router(auth_router)
app.include_router(assets_router)
app.include_router(vulnerabilities_router)
app.include_router(threats_router)
app.include_router(incidents_router)
app.include_router(compliance_router)
app.include_router(risk_correlation_router)
app.include_router(risk_management_router)
app.include_router(users_router)
app.include_router(operations_router)
app.include_router(ai_assistant_router)


class HealthResponse(BaseModel):
    status: str
    service: str
    timestamp: datetime


class OverviewResponse(BaseModel):
    assets_monitored: int
    critical_findings: int
    open_incidents: int
    compliance_score: int
    threat_level: str


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
def health() -> HealthResponse:
    return HealthResponse(
        status="operational",
        service="nexus-api",
        timestamp=datetime.now(timezone.utc),
    )


@app.get("/api/health/ready", response_model=HealthResponse, tags=["System"])
def readiness() -> HealthResponse:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Database unavailable") from exc

    return HealthResponse(
        status="ready",
        service="nexus-api",
        timestamp=datetime.now(timezone.utc),
    )


def _records(db, module: str) -> list[dict]:
    rows = db.scalars(
        select(StoredRecord).where(StoredRecord.module == module)
    ).all()
    return [row.payload for row in rows]


def _compliance_score(controls: list[dict]) -> int:
    if not controls:
        return 0
    implemented = sum(item.get("status") == "Implemented" for item in controls)
    partial = sum(item.get("status") == "Partially implemented" for item in controls)
    return round(((implemented + partial * 0.5) / len(controls)) * 100)


@app.get("/api/v1/overview", response_model=OverviewResponse, tags=["Overview"])
def overview(current_user=Depends(require_module_access("overview"))) -> OverviewResponse:
    """Build dashboard metrics from persisted NEXUS records, not hard-coded demo totals."""
    with SessionLocal() as db:
        assets = _records(db, "assets")
        vulnerabilities = _records(db, "vulnerabilities")
        incidents = _records(db, "incidents")
        controls = _records(db, "compliance")
        threats = _records(db, "threats")

    active_vulnerabilities = [
        item for item in vulnerabilities
        if item.get("status") not in {"Remediated", "False Positive"}
    ]
    active_threats = [
        item for item in threats
        if item.get("status") not in {"Resolved", "False Positive"}
    ]

    severity_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    highest_severity = max(
        (item.get("severity", "Low") for item in active_threats),
        key=lambda severity: severity_rank.get(severity, 0),
        default="Low",
    )
    threat_level = {
        "Critical": "critical",
        "High": "elevated",
        "Medium": "guarded",
        "Low": "low",
    }.get(highest_severity, "low")

    return OverviewResponse(
        assets_monitored=len(assets),
        critical_findings=sum(
            item.get("severity") == "Critical" for item in active_vulnerabilities
        ),
        open_incidents=sum(item.get("status") != "Resolved" for item in incidents),
        compliance_score=_compliance_score(controls),
        threat_level=threat_level,
    )
