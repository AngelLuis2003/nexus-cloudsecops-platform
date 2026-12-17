from fastapi.testclient import TestClient

from app.database import StoredRecord, get_db
from app.main import app


def test_audit_events_are_listed_newest_first_and_filtered(isolated_db_session):
    isolated_db_session.add_all([
        StoredRecord(
            module="audit_events",
            record_id="NX-AUDIT-OLDER",
            payload={
                "id": "NX-AUDIT-OLDER",
                "module": "incidents",
                "entity_type": "incident",
                "entity_id": "NX-INC-OLDER",
                "action": "incident.created",
                "summary": "Older incident created",
                "actor": "Unattributed",
                "changes": {},
                "occurred_at": "2026-12-01T10:00:00+00:00",
            },
        ),
        StoredRecord(
            module="audit_events",
            record_id="NX-AUDIT-NEWER",
            payload={
                "id": "NX-AUDIT-NEWER",
                "module": "compliance",
                "entity_type": "control",
                "entity_id": "DE.CM-01",
                "action": "compliance.control_updated",
                "summary": "Compliance control updated",
                "actor": "Unattributed",
                "changes": {"owner": {"from": "Team A", "to": "Team B"}},
                "occurred_at": "2026-12-02T10:00:00+00:00",
            },
        ),
    ])
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/audit-events")
            filtered = client.get("/api/v1/audit-events?module=compliance")
            limited = client.get("/api/v1/audit-events?limit=1")

        assert response.status_code == 200
        assert [event["id"] for event in response.json()] == [
            "NX-AUDIT-NEWER",
            "NX-AUDIT-OLDER",
        ]
        assert filtered.status_code == 200
        assert len(filtered.json()) == 1
        assert filtered.json()[0]["module"] == "compliance"
        assert limited.status_code == 200
        assert len(limited.json()) == 1
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_audit_event_limit_is_bounded(isolated_db_session):
    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/audit-events?limit=1000")
        assert response.status_code == 422
    finally:
        app.dependency_overrides.pop(get_db, None)
