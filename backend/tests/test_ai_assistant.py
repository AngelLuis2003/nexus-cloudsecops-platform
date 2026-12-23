from fastapi.testclient import TestClient

from app.main import app
from app.routers.ai_assistant import _completion_was_truncated, _validated_provider_url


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


def test_knowledge_base_covers_all_current_application_areas():
    from app.ai_knowledge import KNOWLEDGE

    ids = {item["id"] for item in KNOWLEDGE}
    assert {
        "product-overview",
        "overview",
        "assets",
        "vulnerabilities",
        "threat-detection",
        "incident-response",
        "compliance",
        "risk-engine",
        "risk-cases",
        "audit-trail",
        "operations",
        "user-management",
        "security-architecture",
        "cloud-devsecops",
        "data-integrations",
        "ai-assistant",
    } <= ids


def test_knowledge_retrieval_uses_active_module_context():
    from app.ai_knowledge import retrieve_knowledge

    results = retrieve_knowledge("How do I export a checkpoint?", module="Audit Trail")
    assert results
    assert results[0]["id"] == "audit-trail"


def test_knowledge_explains_sample_data_and_no_live_aws_connection():
    from app.ai_knowledge import retrieve_knowledge

    results = retrieve_knowledge("Is NEXUS connected to AWS?")
    assert results
    assert results[0]["id"] == "data-integrations"
    assert "no live AWS telemetry" in results[0]["content"]



def test_knowledge_retrieval_supports_spanish_questions():
    from app.ai_knowledge import retrieve_knowledge

    results = retrieve_knowledge("¿Cómo investigo una amenaza sospechosa?", module="Threat Detection")
    assert results
    assert results[0]["id"] == "threat-detection"



def test_provider_completion_truncation_is_detected():
    assert _completion_was_truncated({"finish_reason": "length"}) is True
    assert _completion_was_truncated({"finish_reason": "stop"}) is False
    assert _completion_was_truncated({}) is False


def test_threat_knowledge_does_not_claim_undocumented_ui_or_filters():
    from app.ai_knowledge import retrieve_knowledge

    results = retrieve_knowledge("How do I investigate a threat and filter by severity?", module="Threat Detection")
    assert results
    threat = next(item for item in results if item["id"] == "threat-detection")
    content = threat["content"].lower()
    assert "does not define severity or asset query filters" in content
    assert "automatic incident creation/linking" in content
    assert "written to audit trail" in content


def test_chat_request_normalizes_legacy_history_payload_shapes():
    from app.routers.ai_assistant import ChatRequest

    message = {"role": "user", "content": "previous question"}
    assert ChatRequest(message="next", history=[message]).history[0].content == "previous question"
    assert ChatRequest(message="next", history='[{"role":"user","content":"previous question"}]').history[0].content == "previous question"
    assert ChatRequest(message="next", history={"messages": [message]}).history[0].content == "previous question"
    assert ChatRequest(message="next", history={"unexpected": "shape"}).history == []
    assert ChatRequest(message="next", history="not-json").history == []



def test_multilingual_speech_requires_server_side_provider_configuration(monkeypatch):
    monkeypatch.delenv("ELEVENLABS_API_KEY", raising=False)
    monkeypatch.delenv("NEXUS_TTS_VOICE_ID", raising=False)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/ai-assistant/speech",
            json={"text": "Hola, this is a multilingual voice test."},
        )

    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_multilingual_speech_rejects_blank_text():
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/ai-assistant/speech",
            json={"text": "   "},
        )

    assert response.status_code == 422


def test_multilingual_speech_requires_authentication():
    app.dependency_overrides.clear()
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/ai-assistant/speech",
                json={"text": "Hello, hola."},
            )
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()



def test_elevenlabs_error_details_are_extracted_and_secrets_redacted():
    import httpx

    from app.routers.ai_assistant import _extract_elevenlabs_error

    secret = "xi_test_secret_value"
    response = httpx.Response(
        402,
        json={"detail": {"status": "payment_required", "message": f"Insufficient credits for {secret}"}},
    )
    code, message = _extract_elevenlabs_error(response, secret)

    assert code == "payment_required"
    assert message == "Insufficient credits for [REDACTED]"
    assert secret not in message


def test_elevenlabs_error_details_handle_unstructured_and_oversized_messages():
    import httpx

    from app.routers.ai_assistant import _extract_elevenlabs_error

    response = httpx.Response(500, json={"detail": "Provider temporarily unavailable"})
    assert _extract_elevenlabs_error(response, "") == (None, "Provider temporarily unavailable")

    long_response = httpx.Response(500, json={"detail": "x" * 600})
    _, message = _extract_elevenlabs_error(long_response, "")
    assert message is not None
    assert len(message) == 400
