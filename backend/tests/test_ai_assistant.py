from fastapi.testclient import TestClient

from app.main import app
from app.routers.ai_assistant import _validated_provider_url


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


def test_provider_url_defaults_to_openai_and_requires_trusted_https_host(monkeypatch):
    monkeypatch.delenv("NEXUS_AI_BASE_URL", raising=False)
    monkeypatch.delenv("NEXUS_AI_ALLOWED_HOSTS", raising=False)
    assert _validated_provider_url() == "https://api.openai.com/v1"

    monkeypatch.setenv("NEXUS_AI_BASE_URL", "http://127.0.0.1:8000/v1")
    assert _validated_provider_url() is None

    monkeypatch.setenv("NEXUS_AI_BASE_URL", "https://internal-service.local/v1")
    assert _validated_provider_url() is None


def test_provider_url_allows_explicitly_trusted_provider_host(monkeypatch):
    monkeypatch.setenv("NEXUS_AI_BASE_URL", "https://api.example-provider.com/v1")
    monkeypatch.setenv("NEXUS_AI_ALLOWED_HOSTS", "api.example-provider.com")
    assert _validated_provider_url() == "https://api.example-provider.com/v1"
