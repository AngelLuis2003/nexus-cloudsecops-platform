from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi.testclient import TestClient

from app.audit import append_audit_event, audit_integrity_report, create_audit_checkpoint, verify_audit_checkpoint
from app.database import StoredRecord, get_db
from app.main import app
from app.security import get_current_user


def _append_sample(db):
    append_audit_event(
        db,
        module="incidents",
        entity_type="incident",
        entity_id="NX-INC-TEST",
        action="updated",
        summary="Incident status changed.",
        actor="admin@example.com",
        changes={"status": "Contained"},
    )
    db.commit()


def test_signed_audit_event_verifies_and_tampering_is_detected(
    isolated_db_session, monkeypatch
):
    monkeypatch.setenv(
        "AUDIT_SIGNING_KEY",
        "dedicated-audit-signing-key-for-tests-at-least-32-bytes",
    )
    _append_sample(isolated_db_session)

    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "verified"
    assert report["verified_events"] == 1
    assert report["invalid_events"] == 0
    assert report["unverifiable_events"] == 0

    event = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.module == "audit_events"
    ).one()
    changed_payload = dict(event.payload)
    changed_payload["summary"] = "Altered audit content."
    event.payload = changed_payload
    isolated_db_session.commit()

    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "compromised"
    assert report["invalid_events"] == 1
    assert report["verified_events"] == 0


def test_missing_signing_key_does_not_break_audit_writes(
    isolated_db_session, monkeypatch
):
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)
    _append_sample(isolated_db_session)

    event = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.module == "audit_events"
    ).one()
    assert "signature" not in event.payload
    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "partial"
    assert report["unsigned_events"] == 1


def test_signed_events_are_unverifiable_not_compromised_without_key(
    isolated_db_session, monkeypatch
):
    monkeypatch.setenv(
        "AUDIT_SIGNING_KEY",
        "dedicated-audit-signing-key-for-tests-at-least-32-bytes",
    )
    _append_sample(isolated_db_session)
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)

    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "unavailable"
    assert report["unverifiable_events"] == 1
    assert report["invalid_events"] == 0


def test_unsigned_legacy_events_are_reported_as_partial(
    isolated_db_session, monkeypatch
):
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)
    isolated_db_session.add(
        StoredRecord(
            module="audit_events",
            record_id="NX-AUDIT-LEGACY",
            payload={
                "id": "NX-AUDIT-LEGACY",
                "module": "incidents",
                "entity_type": "incident",
                "entity_id": "NX-INC-LEGACY",
                "action": "created",
                "summary": "Legacy event without a signature.",
                "actor": "admin@example.com",
                "changes": {},
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    isolated_db_session.commit()

    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "partial"
    assert report["unsigned_events"] == 1
    assert report["invalid_events"] == 0


def test_integrity_endpoint_is_admin_only(isolated_db_session, monkeypatch):
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(
        id="analyst-1",
        email="analyst@example.com",
        role="analyst",
        is_active=True,
    )
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/audit-events/integrity")
        assert response.status_code == 403
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)


def test_admin_can_read_integrity_report(isolated_db_session, monkeypatch):
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)
    _append_sample(isolated_db_session)

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(
        id="admin-1",
        email="admin@example.com",
        role="admin",
        is_active=True,
    )
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/audit-events/integrity")
        assert response.status_code == 200
        assert response.json()["status"] == "partial"
        assert response.json()["unsigned_events"] == 1
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)



def test_malformed_signature_is_not_hidden_by_missing_key(
    isolated_db_session, monkeypatch
):
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)
    isolated_db_session.add(
        StoredRecord(
            module="audit_events",
            record_id="NX-AUDIT-MALFORMED",
            payload={
                "id": "NX-AUDIT-MALFORMED",
                "module": "incidents",
                "entity_type": "incident",
                "entity_id": "NX-INC-MALFORMED",
                "action": "created",
                "summary": "Malformed signature test.",
                "actor": "admin@example.com",
                "changes": {},
                "occurred_at": datetime.now(timezone.utc).isoformat(),
                "signature": "invalid",
            },
        )
    )
    isolated_db_session.commit()

    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "compromised"
    assert report["invalid_events"] == 1


def test_new_signed_events_form_a_valid_hash_chain(isolated_db_session, monkeypatch):
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "dedicated-audit-signing-key-for-tests-at-least-32-bytes")
    _append_sample(isolated_db_session)
    _append_sample(isolated_db_session)

    report = audit_integrity_report(isolated_db_session)
    assert report["chain_status"] == "verified"
    assert report["chain_checked_events"] == 2
    assert report["chain_invalid_events"] == 0
    assert report["verified_events"] == 2


def test_hash_chain_detects_removed_middle_or_first_event(isolated_db_session, monkeypatch):
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "dedicated-audit-signing-key-for-tests-at-least-32-bytes")
    _append_sample(isolated_db_session)
    _append_sample(isolated_db_session)

    rows = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.module == "audit_events"
    ).all()
    first = min(rows, key=lambda row: row.payload["chain_sequence"])
    isolated_db_session.delete(first)
    isolated_db_session.commit()

    report = audit_integrity_report(isolated_db_session)
    assert report["chain_status"] == "compromised"
    assert report["chain_invalid_events"] > 0


def test_unsigned_legacy_records_do_not_break_new_chain(isolated_db_session, monkeypatch):
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)
    _append_sample(isolated_db_session)
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "dedicated-audit-signing-key-for-tests-at-least-32-bytes")
    _append_sample(isolated_db_session)

    report = audit_integrity_report(isolated_db_session)
    assert report["unsigned_events"] == 1
    assert report["chain_status"] == "verified"
    assert report["chain_checked_events"] == 1
    assert report["chain_invalid_events"] == 0

    rows = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.module == "audit_events"
    ).all()
    legacy = next(row for row in rows if "signature" not in row.payload)
    signed = next(row for row in rows if "signature" in row.payload)
    assert "chain_sequence" not in legacy.payload
    assert "chain_hash" not in legacy.payload
    assert signed.payload["chain_sequence"] == 1
    assert signed.payload["previous_hash"] == "NEXUS-AUDIT-CHAIN-GENESIS-V1"



def test_startup_initializes_chain_once_and_preserves_legacy_events(
    isolated_db_session, monkeypatch
):
    from app.audit import initialize_audit_chain

    isolated_db_session.add(
        StoredRecord(
            module="audit_events",
            record_id="NX-AUDIT-LEGACY-BOOTSTRAP",
            payload={
                "id": "NX-AUDIT-LEGACY-BOOTSTRAP",
                "module": "incidents",
                "entity_type": "incident",
                "entity_id": "NX-INC-LEGACY",
                "action": "created",
                "summary": "Existing legacy event.",
                "actor": "admin@example.com",
                "changes": {},
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            },
        )
    )
    isolated_db_session.commit()
    legacy_before = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.record_id == "NX-AUDIT-LEGACY-BOOTSTRAP"
    ).one().payload.copy()

    monkeypatch.setenv(
        "AUDIT_SIGNING_KEY",
        "dedicated-audit-signing-key-for-tests-at-least-32-bytes",
    )
    assert initialize_audit_chain(isolated_db_session) is True
    assert initialize_audit_chain(isolated_db_session) is False

    legacy_after = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.record_id == "NX-AUDIT-LEGACY-BOOTSTRAP"
    ).one().payload
    assert legacy_after == legacy_before

    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "partial"
    assert report["unsigned_events"] == 1
    assert report["chain_status"] == "verified"
    assert report["chain_checked_events"] == 1
    assert report["chain_invalid_events"] == 0

    chain_event = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.module == "audit_events",
        StoredRecord.record_id != "NX-AUDIT-LEGACY-BOOTSTRAP",
    ).one().payload
    assert chain_event["module"] == "audit"
    assert chain_event["action"] == "initialized"
    assert chain_event["actor"] == "system:nexus-api"
    assert chain_event["chain_sequence"] == 1


def test_startup_does_not_initialize_chain_without_signing_key(
    isolated_db_session, monkeypatch
):
    from app.audit import initialize_audit_chain

    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)
    assert initialize_audit_chain(isolated_db_session) is False
    assert isolated_db_session.query(StoredRecord).filter(
        StoredRecord.module == "audit_events"
    ).count() == 0



def test_external_audit_checkpoint_verifies_after_new_events(isolated_db_session, monkeypatch):
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "dedicated-audit-signing-key-for-tests-at-least-32-bytes")
    _append_sample(isolated_db_session)
    checkpoint = create_audit_checkpoint(isolated_db_session)
    assert checkpoint is not None
    assert checkpoint["chain_sequence"] == 1

    _append_sample(isolated_db_session)
    result = verify_audit_checkpoint(isolated_db_session, checkpoint)
    assert result["status"] == "verified"
    assert result["checkpoint_chain_sequence"] == 1
    assert result["current_chain_sequence"] == 2
    assert result["new_events_since_checkpoint"] == 1


def test_external_audit_checkpoint_detects_removed_chain_tail(isolated_db_session, monkeypatch):
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "dedicated-audit-signing-key-for-tests-at-least-32-bytes")
    _append_sample(isolated_db_session)
    _append_sample(isolated_db_session)
    checkpoint = create_audit_checkpoint(isolated_db_session)
    assert checkpoint is not None
    assert checkpoint["chain_sequence"] == 2

    latest = isolated_db_session.query(StoredRecord).filter(
        StoredRecord.module == "audit_events"
    ).all()
    tail = next(row for row in latest if row.payload.get("chain_sequence") == 2)
    isolated_db_session.delete(tail)
    isolated_db_session.commit()

    result = verify_audit_checkpoint(isolated_db_session, checkpoint)
    assert result["status"] == "rollback_detected"
    assert result["current_chain_sequence"] == 1


def test_external_audit_checkpoint_rejects_tampering(isolated_db_session, monkeypatch):
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "dedicated-audit-signing-key-for-tests-at-least-32-bytes")
    _append_sample(isolated_db_session)
    checkpoint = create_audit_checkpoint(isolated_db_session)
    assert checkpoint is not None

    checkpoint["chain_head_hash"] = "0" * 64
    result = verify_audit_checkpoint(isolated_db_session, checkpoint)
    assert result["status"] == "invalid_checkpoint"


def test_external_audit_checkpoint_requires_signing_key_and_valid_chain(isolated_db_session, monkeypatch):
    monkeypatch.delenv("AUDIT_SIGNING_KEY", raising=False)
    assert create_audit_checkpoint(isolated_db_session) is None
    assert verify_audit_checkpoint(isolated_db_session, {})["status"] == "unavailable"
