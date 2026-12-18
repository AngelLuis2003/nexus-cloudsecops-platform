from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit_integrity_report, create_audit_checkpoint, verify_audit_checkpoint
from app.database import StoredRecord, User, get_db
from app.security import get_current_user, require_module_access

router = APIRouter(
    prefix="/api/v1/audit-events",
    tags=["Audit Trail"],
    dependencies=[Depends(require_module_access("audit_events"))],
)


class AuditEvent(BaseModel):
    id: str
    module: str
    entity_type: str
    entity_id: str
    action: str
    summary: str
    actor: str
    changes: dict[str, Any]
    occurred_at: str


class AuditCheckpointRequest(BaseModel):
    checkpoint: dict[str, Any]


class AuditIntegrityResponse(BaseModel):
    status: str
    total_events: int
    verified_events: int
    unsigned_events: int
    invalid_events: int
    unverifiable_events: int
    chain_status: str
    chain_checked_events: int
    chain_invalid_events: int
    chain_head_hash: str | None
    checked_at: str


@router.get("", response_model=list[AuditEvent])
def list_audit_events(
    module: str | None = Query(default=None, min_length=2, max_length=40),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[AuditEvent]:
    """Return the newest persisted audit events, optionally filtered by module."""
    statement = select(StoredRecord).where(StoredRecord.module == "audit_events")
    rows = db.scalars(statement).all()
    events = [AuditEvent.model_validate(row.payload) for row in rows]
    if current_user.role != "admin":
        if module == "identity":
            raise HTTPException(
                status_code=403,
                detail="Identity audit events are restricted to administrators.",
            )
        events = [event for event in events if event.module != "identity"]
    if module:
        events = [event for event in events if event.module == module]
    events.sort(key=lambda event: event.occurred_at, reverse=True)
    return events[:limit]


@router.get("/integrity", response_model=AuditIntegrityResponse)
def get_audit_integrity(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AuditIntegrityResponse:
    """Verify signed events; integrity details are restricted to administrators."""
    if (current_user.role or "").strip().lower() != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")
    return AuditIntegrityResponse(**audit_integrity_report(db))



@router.get("/integrity/checkpoint")
def export_audit_checkpoint(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Export a signed checkpoint for storage outside the NEXUS database."""
    if (current_user.role or "").strip().lower() != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")
    checkpoint = create_audit_checkpoint(db)
    if checkpoint is None:
        raise HTTPException(
            status_code=409,
            detail="A checkpoint cannot be exported until the audit signing key and a valid chain are available.",
        )
    return checkpoint


@router.post("/integrity/checkpoint/verify")
def verify_external_audit_checkpoint(
    request: AuditCheckpointRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Verify a previously exported checkpoint against the current audit chain."""
    if (current_user.role or "").strip().lower() != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")
    result = verify_audit_checkpoint(db, request.checkpoint)
    if result["status"] == "unavailable":
        raise HTTPException(status_code=503, detail=result["reason"])
    return result
