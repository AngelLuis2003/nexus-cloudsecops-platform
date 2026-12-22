from fastapi.testclient import TestClient

from app.main import app


def test_ai_assistant_returns_documented_answer_without_external_provider(monkeypatch):
    monkeypatch.delenv("NEXUS_AI_API_KEY", raising=False)
    monkeypatch.delenv("NEXUS_AI_MODEL", raising=False)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/ai-assistant/chat",
            json={
                "message": "What does a critical vulnerability mean?",
                "module": "Vulnerability management",
                "history": [],
            },
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "knowledge"
    assert "CVSS" in payload["answer"]
    assert "Vulnerability Management" in payload["sources"]


def test_ai_assistant_rejects_blank_message():
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/ai-assistant/chat",
            json={"message": "   "},
        )

    assert response.status_code == 422


def test_ai_assistant_is_authenticated(monkeypatch):
    app.dependency_overrides.clear()
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/ai-assistant/chat",
                json={"message": "Explain Asset Inventory"},
            )
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()
