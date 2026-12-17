from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app.database import StoredRecord


def append_audit_event(
    db: Session,
    *,
    module: str,
    entity_type: str,
    entity_id: str,
    action: str,
    summary: str,
    actor: str,
    changes: dict | None = None,
) -> None:
    """Append a structured, append-only audit event in the caller's transaction.

    Actor attribution is deliberately explicit: current module endpoints do not
    consistently provide an authenticated principal, so events are not falsely
    attributed to a named user.
    """
    event_id = f"NX-AUDIT-{uuid4().hex[:12].upper()}"
    occurred_at = datetime.now(timezone.utc)
    payload = {
        "id": event_id,
        "module": module,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "action": action,
        "summary": summary,
        "actor": actor,
        "changes": changes or {},
        "occurred_at": occurred_at.isoformat(),
    }
    db.add(
        StoredRecord(
            module="audit_events",
            record_id=event_id,
            payload=payload,
        )
    )
