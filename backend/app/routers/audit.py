from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import StoredRecord, User, get_db
from app.security import get_current_user, require_module_access

router = APIRouter(prefix="/api/v1/audit-events", tags=["Audit Trail"], dependencies=[Depends(require_module_access("audit_events"))])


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
            raise HTTPException(status_code=403, detail="Identity audit events are restricted to administrators.")
        events = [event for event in events if event.module != "identity"]
    if module:
        events = [event for event in events if event.module == module]
    events.sort(key=lambda event: event.occurred_at, reverse=True)
    return events[:limit]
