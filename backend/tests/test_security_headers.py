from fastapi.testclient import TestClient

from app.main import app


def test_api_responses_include_baseline_security_headers():
    expected_headers = {
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), geolocation=(), microphone=()",
    }

    with TestClient(app) as client:
        response = client.get("/api/health")

    assert response.status_code == 200
    for header, expected_value in expected_headers.items():
        assert response.headers.get(header) == expected_value


def test_error_responses_include_baseline_security_headers():
    with TestClient(app) as client:
        response = client.get("/api/route-that-does-not-exist")

    assert response.status_code == 404
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
