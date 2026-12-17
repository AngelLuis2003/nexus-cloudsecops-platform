import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import StoredRecord


_SIGNING_KEY_ENV = "AUDIT_SIGNING_KEY"


def _signing_key() -> bytes | None:
    """Return the dedicated audit key, or None when signing is not configured.

    Audit signing is deliberately independent from JWT authentication. A missing
    key must never break normal operational writes; those events remain visible
    and are reported as unsigned until signing is configured.
    """
    secret = os.getenv(_SIGNING_KEY_ENV, "")
    key = secret.encode("utf-8")
    if len(key) < 32:
        return None
    return key


def _canonical_event(payload: dict) -> bytes:
    unsigned = {key: value for key, value in payload.items() if key != "signature"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_audit_event(payload: dict) -> str | None:
    key = _signing_key()
    if key is None:
        return None
    return hmac.new(key, _canonical_event(payload), hashlib.sha256).hexdigest()


def verify_audit_event(payload: dict) -> bool | None:
    """Return True/False when verifiable, or None when the key is unavailable."""
    signature = payload.get("signature")
    if not isinstance(signature, str) or len(signature) != 64:
        return False
    key = _signing_key()
    if key is None:
        return None
    expected = hmac.new(key, _canonical_event(payload), hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def audit_integrity_report(db: Session) -> dict:
    rows = db.scalars(
        select(StoredRecord).where(StoredRecord.module == "audit_events")
    ).all()
    valid = invalid = unsigned = unverifiable = 0
    for row in rows:
        signature = row.payload.get("signature")
        if signature is None:
            unsigned += 1
            continue
        result = verify_audit_event(row.payload)
        if result is True:
            valid += 1
        elif result is False:
            invalid += 1
        else:
            unverifiable += 1

    total = len(rows)
    if unverifiable:
        # Never label records compromised merely because the verification key
        # is temporarily unavailable.
        status = "unavailable"
    elif invalid:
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
        "unverifiable_events": unverifiable,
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
    """Append an audit event in the caller's transaction.

    HMAC-SHA256 detects changes to signed event content. The authenticated actor
    is supplied by the route handler; identity is never inferred here. If the
    dedicated signing key is absent, the event is still persisted unsigned.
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
    signature = sign_audit_event(payload)
    if signature is not None:
        payload["signature"] = signature
    db.add(
        StoredRecord(
            module="audit_events",
            record_id=event_id,
            payload=payload,
        )
    )
