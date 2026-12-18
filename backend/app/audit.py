import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.database import StoredRecord

_SIGNING_KEY_ENV = "AUDIT_SIGNING_KEY"
_CHAIN_GENESIS = "NEXUS-AUDIT-CHAIN-GENESIS-V1"
_POSTGRES_CHAIN_LOCK_ID = 564991234567890123


def _signing_key() -> bytes | None:
    secret = os.getenv(_SIGNING_KEY_ENV, "")
    key = secret.encode("utf-8")
    return key if len(key) >= 32 else None


def _canonical_event(payload: dict) -> bytes:
    unsigned = {key: value for key, value in payload.items() if key not in {"signature", "chain_hash"}}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_audit_event(payload: dict) -> str | None:
    key = _signing_key()
    if key is None:
        return None
    return hmac.new(key, _canonical_event(payload), hashlib.sha256).hexdigest()


def verify_audit_event(payload: dict) -> bool | None:
    signature = payload.get("signature")
    if not isinstance(signature, str) or len(signature) != 64:
        return False
    key = _signing_key()
    if key is None:
        return None
    expected = hmac.new(key, _canonical_event(payload), hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def _event_chain_hash(payload: dict) -> str:
    signature = payload.get("signature", "")
    return hashlib.sha256(_canonical_event(payload) + bytes([0]) + signature.encode("ascii")).hexdigest()


def _lock_chain_append(db: Session) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _POSTGRES_CHAIN_LOCK_ID})


def _chain_report(events: list[dict]) -> dict:
    chain_events = [event for event in events if any(key in event for key in ("chain_sequence", "previous_hash", "chain_hash"))]
    if not chain_events:
        return {"chain_status": "not_started", "chain_checked_events": 0, "chain_invalid_events": 0, "chain_head_hash": None}

    malformed = 0
    usable = []
    for event in chain_events:
        sequence, previous_hash, chain_hash = event.get("chain_sequence"), event.get("previous_hash"), event.get("chain_hash")
        if not isinstance(sequence, int) or sequence < 1 or not isinstance(previous_hash, str) or not isinstance(chain_hash, str) or len(chain_hash) != 64:
            malformed += 1
        else:
            usable.append(event)

    usable.sort(key=lambda event: event["chain_sequence"])
    invalid = malformed
    expected_sequence, expected_previous, head_hash = 1, _CHAIN_GENESIS, None
    for event in usable:
        sequence = event["chain_sequence"]
        if sequence != expected_sequence:
            invalid += 1
        if event["previous_hash"] != expected_previous:
            invalid += 1
        if not hmac.compare_digest(event["chain_hash"], _event_chain_hash(event)):
            invalid += 1
        expected_sequence = sequence + 1
        expected_previous = event["chain_hash"]
        head_hash = event["chain_hash"]

    return {
        "chain_status": "compromised" if invalid else "verified",
        "chain_checked_events": len(chain_events),
        "chain_invalid_events": invalid,
        "chain_head_hash": head_hash,
    }


def audit_integrity_report(db: Session) -> dict:
    rows = db.scalars(select(StoredRecord).where(StoredRecord.module == "audit_events")).all()
    events = [row.payload for row in rows]
    valid = invalid = unsigned = unverifiable = 0
    for payload in events:
        if payload.get("signature") is None:
            unsigned += 1
            continue
        result = verify_audit_event(payload)
        if result is True:
            valid += 1
        elif result is False:
            invalid += 1
        else:
            unverifiable += 1

    chain = _chain_report(events)
    total = len(events)
    if invalid or chain["chain_invalid_events"]:
        status = "compromised"
    elif unverifiable:
        status = "unavailable"
    elif unsigned or chain["chain_status"] == "not_started":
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
        **chain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def append_audit_event(db: Session, *, module: str, entity_type: str, entity_id: str, action: str, summary: str, actor: str, changes: dict | None = None) -> None:
    """Append a signed, hash-linked event. Legacy events remain unchanged.

    PostgreSQL appends are serialized with a transaction-scoped advisory lock.
    The chain detects internal deletion/reordering and content changes. Without
    an independent checkpoint, deletion of the newest tail cannot be proven.
    """
    _lock_chain_append(db)
    existing = db.scalars(select(StoredRecord).where(StoredRecord.module == "audit_events")).all()
    chain_events = [
        row.payload for row in existing
        if isinstance(row.payload.get("chain_sequence"), int) and isinstance(row.payload.get("chain_hash"), str)
    ]
    last_event = max(chain_events, key=lambda event: event["chain_sequence"], default=None)

    event_id = f"NX-AUDIT-{uuid4().hex[:12].upper()}"
    payload = {
        "id": event_id,
        "module": module,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "action": action,
        "summary": summary,
        "actor": actor,
        "changes": changes or {},
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }
    if _signing_key() is not None:
        payload["chain_sequence"] = last_event["chain_sequence"] + 1 if last_event else 1
        payload["previous_hash"] = last_event["chain_hash"] if last_event else _CHAIN_GENESIS
        signature = sign_audit_event(payload)
        if signature is not None:
            payload["signature"] = signature
            payload["chain_hash"] = _event_chain_hash(payload)

    db.add(StoredRecord(module="audit_events", record_id=event_id, payload=payload))


def initialize_audit_chain(db: Session) -> bool:
    """Create the first signed chain event once, preserving legacy records."""
    if _signing_key() is None:
        return False

    _lock_chain_append(db)
    existing = db.scalars(
        select(StoredRecord).where(StoredRecord.module == "audit_events")
    ).all()
    has_chain_metadata = any(
        any(key in row.payload for key in ("chain_sequence", "previous_hash", "chain_hash"))
        for row in existing
    )
    if has_chain_metadata:
        return False

    append_audit_event(
        db,
        module="audit",
        entity_type="audit_chain",
        entity_id="NEXUS-AUDIT-CHAIN",
        action="initialized",
        summary="Audit hash chain initialized by NEXUS API startup.",
        actor="system:nexus-api",
        changes={"chain_version": 1, "legacy_events_preserved": True},
    )
    db.commit()
    return True
