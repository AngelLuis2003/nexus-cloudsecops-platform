import json

from fastapi.testclient import TestClient

from app import main
from app.security import get_current_user
from app.routers import observability


def test_request_middleware_adds_request_id_and_records_metrics(monkeypatch):
    observability.reset_metrics()
    logged_records = []
    monkeypatch.setattr(observability.logger, "info", logged_records.append)

    with TestClient(main.app) as client:
        response = client.get("/api/health?probe=not-logged")

    assert response.status_code == 200
    assert response.headers.get("X-Request-ID")
    snapshot = observability._metrics_snapshot()
    assert snapshot["requests_total"] >= 1
    assert snapshot["status_counts"]["200"] >= 1
    assert logged_records
    payload = json.loads(logged_records[-1])
    assert payload["event"] == "http_request"
    assert payload["status_code"] == 200
    assert payload["route"] == "/api/health"
    assert "probe=not-logged" not in logged_records[-1]


def test_admin_can_read_operational_metrics():
    observability.reset_metrics()
    with TestClient(main.app) as client:
        client.get("/api/health")
        response = client.get("/api/v1/operations/metrics")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "operational"
    assert payload["requests_total"] >= 1
    assert "200" in payload["status_counts"]
    assert payload["average_latency_ms"] >= 0
    assert payload["p95_latency_ms"] >= 0


def test_non_admin_cannot_read_operational_metrics():
    main.app.dependency_overrides[get_current_user] = lambda: type(
        "Viewer", (), {"id": "viewer-1", "email": "viewer@nexus.local", "role": "viewer", "is_active": True}
    )()
    try:
        with TestClient(main.app) as client:
            response = client.get("/api/v1/operations/metrics")
        assert response.status_code == 403
    finally:
        main.app.dependency_overrides.pop(get_current_user, None)
