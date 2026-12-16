import pytest
from fastapi.testclient import TestClient

from app.database import StoredRecord, get_db
from app.main import app


@pytest.fixture
def risk_client(isolated_db_session):
    isolated_db_session.add(
        StoredRecord(
            module="assets",
            record_id="NX-ASSET-TEST",
            payload={
                "id": "NX-ASSET-TEST",
                "name": "risk-test-asset",
                "criticality": "high",
                "public_exposure": False,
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


def test_create_risk_case_returns_open_case(risk_client):
    response = risk_client.post(
        "/api/v1/risk-cases",
        json={
            "asset_id": "NX-ASSET-TEST",
            "owner": "Cloud Security",
            "treatment_plan": "Review security configuration",
            "analyst_notes": "Created during automated test",
        },
    )

    assert response.status_code == 201
    case = response.json()
    assert case["asset_id"] == "NX-ASSET-TEST"
    assert case["asset_name"] == "risk-test-asset"
    assert case["status"] == "Open"
    assert case["owner"] == "Cloud Security"
    assert len(case["activity"]) == 1
    assert case["activity"][0]["event"] == "Case created"


def test_create_duplicate_risk_case_returns_conflict(risk_client):
    payload = {"asset_id": "NX-ASSET-TEST"}

    first = risk_client.post("/api/v1/risk-cases", json=payload)
    duplicate = risk_client.post("/api/v1/risk-cases", json=payload)

    assert first.status_code == 201
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == (
        "A risk treatment case already exists for this asset"
    )


def test_create_risk_case_for_unknown_asset_returns_not_found(risk_client):
    response = risk_client.post(
        "/api/v1/risk-cases",
        json={"asset_id": "NX-ASSET-MISSING"},
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Asset not found"


def test_risk_case_requires_evidence_before_mitigation(risk_client):
    created = risk_client.post(
        "/api/v1/risk-cases",
        json={"asset_id": "NX-ASSET-TEST"},
    )
    case_id = created.json()["id"]

    missing_reason = risk_client.patch(
        f"/api/v1/risk-cases/{case_id}",
        json={"status": "Mitigated"},
    )
    short_reason = risk_client.patch(
        f"/api/v1/risk-cases/{case_id}",
        json={"status": "Mitigated", "reason": "Done"},
    )

    assert missing_reason.status_code == 422
    assert short_reason.status_code == 422
    errors = short_reason.json()["detail"]
    assert any(
        "at least 10 characters" in error.get("msg", "")
        for error in errors
    )


def test_risk_case_must_be_mitigated_or_accepted_before_closing(risk_client):
    created = risk_client.post(
        "/api/v1/risk-cases",
        json={"asset_id": "NX-ASSET-TEST"},
    )
    case_id = created.json()["id"]

    premature_close = risk_client.patch(
        f"/api/v1/risk-cases/{case_id}",
        json={
            "status": "Closed",
            "reason": "Attempted premature closure",
        },
    )

    assert premature_close.status_code == 409
    assert "only be closed" in premature_close.json()["detail"]


def test_risk_case_can_be_mitigated_and_then_closed(risk_client):
    created = risk_client.post(
        "/api/v1/risk-cases",
        json={"asset_id": "NX-ASSET-TEST"},
    )
    case_id = created.json()["id"]

    mitigated = risk_client.patch(
        f"/api/v1/risk-cases/{case_id}",
        json={
            "status": "Mitigated",
            "reason": "Applied and verified remediation",
        },
    )
    closed = risk_client.patch(
        f"/api/v1/risk-cases/{case_id}",
        json={
            "status": "Closed",
            "reason": "Validated remediation and closure",
        },
    )

    assert mitigated.status_code == 200
    assert mitigated.json()["status"] == "Mitigated"
    assert len(mitigated.json()["activity"]) == 2

    assert closed.status_code == 200
    assert closed.json()["status"] == "Closed"
    assert len(closed.json()["activity"]) == 3


def test_risk_case_updates_are_persisted_and_returned_by_list(risk_client):
    created = risk_client.post(
        "/api/v1/risk-cases",
        json={"asset_id": "NX-ASSET-TEST"},
    )
    assert created.status_code == 201
    case_id = created.json()["id"]

    updated = risk_client.patch(
        f"/api/v1/risk-cases/{case_id}",
        json={
            "owner": "Platform Security",
            "treatment_plan": "Rotate credentials and restrict network access",
            "analyst_notes": "Changes reviewed during regression testing",
        },
    )

    assert updated.status_code == 200
    updated_case = updated.json()
    assert updated_case["owner"] == "Platform Security"
    assert updated_case["treatment_plan"] == (
        "Rotate credentials and restrict network access"
    )
    assert updated_case["analyst_notes"] == (
        "Changes reviewed during regression testing"
    )
    assert len(updated_case["activity"]) == 4

    listed = risk_client.get("/api/v1/risk-cases")

    assert listed.status_code == 200
    persisted_case = next(
        case for case in listed.json() if case["id"] == case_id
    )
    assert persisted_case["owner"] == "Platform Security"
    assert persisted_case["treatment_plan"] == (
        "Rotate credentials and restrict network access"
    )
    assert persisted_case["analyst_notes"] == (
        "Changes reviewed during regression testing"
    )
    assert len(persisted_case["activity"]) == 4
