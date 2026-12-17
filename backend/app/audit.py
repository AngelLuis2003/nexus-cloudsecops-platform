import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import StoredRecord


def _signing_key() -> bytes:
    secret = os.getenv("JWT_SECRET_KEY", "")
    if len(secret) < 32:
        raise RuntimeError("Audit signing is unavailable: JWT_SECRET_KEY must contain at least 32 characters.")
    return hmac.new(
        secret.encode("utf-8"),
        b"NEXUS-AUDIT-EVENT-SIGNING-V1",
        hashlib.sha256,
    ).digest()


def _canonical_event(payload: dict) -> bytes:
    unsigned = {key: value for key, value in payload.items() if key != "signature"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_audit_event(payload: dict) -> str:
    return hmac.new(_signing_key(), _canonical_event(payload), hashlib.sha256).hexdigest()


def verify_audit_event(payload: dict) -> bool:
    signature = payload.get("signature")
    if not isinstance(signature, str) or len(signature) != 64:
        return False
    try:
        expected = sign_audit_event(payload)
    except RuntimeError:
        return False
    return hmac.compare_digest(signature, expected)


def audit_integrity_report(db: Session) -> dict:
    rows = db.scalars(
        select(StoredRecord).where(StoredRecord.module == "audit_events")
    ).all()
    valid = invalid = unsigned = 0
    for row in rows:
        signature = row.payload.get("signature")
        if signature is None:
            unsigned += 1
        elif verify_audit_event(row.payload):
            valid += 1
        else:
            invalid += 1

    total = len(rows)
    if invalid:
        status = "compromised"
    elif unsigned:
        status = "partial"
    elif total:
        status = "verified"
    else:
        status = "empty"

    return {
        "status": status,
        "total_events": total,
        "verified_events": valid,
        "unsigned_events": unsigned,
        "invalid_events": invalid,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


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
    """Append a signed audit event in the caller's transaction.

    HMAC-SHA256 detects changes to signed event content. The authenticated actor
    is supplied by the route handler; identity is never inferred here.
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
    payload["signature"] = sign_audit_event(payload)
    db.add(
        StoredRecord(
            module="audit_events",
            record_id=event_id,
            payload=payload,
        )
    )
