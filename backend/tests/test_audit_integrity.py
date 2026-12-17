from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.audit import append_audit_event, audit_integrity_report
from app.database import StoredRecord
from app.main import app
from app.security import get_current_user


def test_signed_audit_event_verifies_and_tampering_is_detected(isolated_db_session, monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-characters-long")
    append_audit_event(
        isolated_db_session,
        module="incidents",
        entity_type="incident",
        entity_id="NX-INC-TEST",
        action="updated",
        summary="Incident status changed.",
        actor="admin@example.com",
        changes={"status": "Contained"},
    )
    isolated_db_session.commit()

    report = audit_integrity_report(isolated_db_session)
    assert report["status"] == "verified"
    assert report["verified_events"] == 1
    assert report["invalid_events"] == 0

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


def test_unsigned_legacy_events_are_reported_as_partial(isolated_db_session):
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


def test_integrity_endpoint_is_admin_only(isolated_db_session):
    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides[get_current_user] = lambda: type(
        "CurrentUser", (), {"id": "analyst-1", "email": "analyst@example.com", "role": "analyst"}
    )()
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/audit-events/integrity")
            assert response.status_code == 403
    finally:
        app.dependency_overrides.pop(get_current_user, None)
