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
                "actor": "qa@nexus.local",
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


def test_core_module_mutations_append_audit_events_without_copying_sensitive_text(
    isolated_db_session,
):
    isolated_db_session.add_all([
        StoredRecord(
            module="compliance",
            record_id="DE.CM-01",
            payload={
                "control_id": "DE.CM-01",
                "function": "DETECT",
                "category": "Continuous Monitoring",
                "title": "Network and service monitoring",
                "description": "Monitor networks and services.",
                "status": "Partially implemented",
                "owner": "Security Operations",
                "evidence": "Initial sample evidence",
                "last_assessed": "2026-12-01T10:00:00+00:00",
            },
        ),
        StoredRecord(
            module="assets",
            record_id="NX-ASSET-TEST",
            payload={
                "id": "NX-ASSET-TEST",
                "name": "test-asset",
                "criticality": "high",
                "public_exposure": False,
            },
        ),
        StoredRecord(
            module="threats",
            record_id="NX-DET-TEST",
            payload={
                "id": "NX-DET-TEST",
                "rule_id": "NEXUS-TEST-001",
                "title": "Test detection",
                "description": "Test detection record",
                "severity": "High",
                "asset_id": "NX-ASSET-TEST",
                "asset_name": "test-asset",
                "event_type": "test_event",
                "source": "test fixture",
                "status": "New",
                "detected_at": "2026-12-01T10:00:00Z",
                "evidence": "Do not copy this detection evidence into audit logs.",
            },
        ),
    ])
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            incident = client.post(
                "/api/v1/incidents",
                json={
                    "title": "Audit trail test incident",
                    "description": "Validate the audit event pipeline.",
                    "severity": "High",
                    "asset_id": "NX-ASSET-TEST",
                    "asset_name": "test-asset",
                    "assigned_to": "Security Analyst",
                },
            )
            compliance = client.patch(
                "/api/v1/compliance/DE.CM-01",
                json={
                    "owner": "Cloud Security",
                    "evidence": "Sensitive evidence text must not be copied.",
                },
            )
            threat = client.patch(
                "/api/v1/threats/NX-DET-TEST",
                json={"status": "Investigating"},
            )
            risk_case = client.post(
                "/api/v1/risk-cases",
                json={"asset_id": "NX-ASSET-TEST", "owner": "Security Team"},
            )
            risk_case_update = client.patch(
                f"/api/v1/risk-cases/{risk_case.json()['id']}",
                json={
                    "owner": "Cloud Security",
                    "analyst_notes": "Private analyst note must not enter the audit feed.",
                },
            )
            events = client.get("/api/v1/audit-events")

        assert incident.status_code == 201
        assert compliance.status_code == 200
        assert threat.status_code == 200
        assert risk_case.status_code == 201
        assert risk_case_update.status_code == 200
        assert events.status_code == 200

        audit_events = events.json()
        actions = {event["action"] for event in audit_events}
        assert "incident.created" in actions
        assert "compliance.control_updated" in actions
        assert "threat.status_updated" in actions
        assert "risk_case.created" in actions
        assert "risk_case.updated" in actions

        compliance_event = next(
            event for event in audit_events
            if event["action"] == "compliance.control_updated"
        )
        assert compliance_event["changes"]["owner"] == {
            "from": "Security Operations",
            "to": "Cloud Security",
        }
        assert compliance_event["changes"]["evidence"] == {"changed": True}
        assert "Sensitive evidence text" not in str(compliance_event["changes"])
        assert compliance_event["actor"] == "qa@nexus.local"

        risk_event = next(
            event for event in audit_events
            if event["action"] == "risk_case.updated"
        )
        assert risk_event["changes"]["owner"] == {
            "from": "Security Team",
            "to": "Cloud Security",
        }
        assert risk_event["changes"]["analyst_notes"] == {"changed": True}
        assert "Private analyst note" not in str(risk_event["changes"])
    finally:
        app.dependency_overrides.pop(get_db, None)
