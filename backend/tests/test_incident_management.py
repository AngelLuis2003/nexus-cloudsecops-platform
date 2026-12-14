import pytest
from fastapi.testclient import TestClient

from app.database import StoredRecord, get_db
from app.main import app


@pytest.fixture
def incident_client(isolated_db_session):
    isolated_db_session.add(
        StoredRecord(
            module="incidents",
            record_id="NX-INC-TEST-001",
            payload={
                "id": "NX-INC-TEST-001",
                "title": "Incident persistence regression test",
                "description": "Verify incident updates remain available after listing.",
                "severity": "High",
                "asset_id": "NX-ASSET-TEST",
                "asset_name": "incident-test-asset",
                "assigned_to": "Unassigned",
                "status": "Open",
                "response_notes": "",
                "created_at": "2026-12-01T10:00:00Z",
                "updated_at": "2026-12-01T10:00:00Z",
            },
        )
    )
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_incident_updates_are_persisted_and_returned_by_list(incident_client):
    updated = incident_client.patch(
        "/api/v1/incidents/NX-INC-TEST-001",
        json={
            "status": "Investigating",
            "assigned_to": "Platform Security",
            "response_notes": "Reviewed the event and restricted the affected access.",
        },
    )

    assert updated.status_code == 200
    updated_incident = updated.json()
    assert updated_incident["status"] == "Investigating"
    assert updated_incident["assigned_to"] == "Platform Security"
    assert updated_incident["response_notes"] == (
        "Reviewed the event and restricted the affected access."
    )

    listed = incident_client.get("/api/v1/incidents")

    assert listed.status_code == 200
    persisted_incident = next(
        incident
        for incident in listed.json()
        if incident["id"] == "NX-INC-TEST-001"
    )
    assert persisted_incident["status"] == "Investigating"
    assert persisted_incident["assigned_to"] == "Platform Security"
    assert persisted_incident["response_notes"] == (
        "Reviewed the event and restricted the affected access."
    )
    assert persisted_incident["updated_at"] == updated_incident["updated_at"]
