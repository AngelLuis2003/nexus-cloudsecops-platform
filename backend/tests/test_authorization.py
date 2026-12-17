from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.database import User, get_db
from app.main import app
from app.security import get_current_user, hash_password


def test_protected_api_requires_valid_jwt_and_audit_uses_authenticated_actor(
    isolated_db_session, monkeypatch
):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-characters-long")

    isolated_db_session.add(
        User(
            id="auth-test-user",
            email="analyst@example.com",
            password_hash=hash_password("Strong-Test-Password-123!"),
            role="analyst",
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
    )
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            assert client.get("/api/v1/assets").status_code == 401
            assert client.get("/api/v1/audit-events").status_code == 401
            assert client.get(
                "/api/v1/assets",
                headers={"Authorization": "Bearer invalid-token"},
            ).status_code == 401

            login = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "analyst@example.com",
                    "password": "Strong-Test-Password-123!",
                },
            )
            assert login.status_code == 200
            token = login.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            assert client.get("/api/v1/assets", headers=headers).status_code == 200
            created = client.post(
                "/api/v1/incidents",
                headers=headers,
                json={
                    "title": "Authenticated audit test",
                    "description": "Confirm the authenticated principal is recorded.",
                    "severity": "Medium",
                    "asset_id": "NX-ASSET-001",
                    "asset_name": "prod-customer-data",
                },
            )
            assert created.status_code == 201

            events = client.get("/api/v1/audit-events", headers=headers)
            assert events.status_code == 200
            created_event = next(
                event for event in events.json()
                if event["entity_id"] == created.json()["id"]
            )
            assert created_event["actor"] == "analyst@example.com"
    finally:
        app.dependency_overrides.pop(get_db, None)



def test_viewer_role_can_read_but_cannot_mutate_business_records(
    isolated_db_session, monkeypatch
):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-characters-long")
    isolated_db_session.add(
        User(
            id="viewer-test-user",
            email="viewer@example.com",
            password_hash=hash_password("Strong-Viewer-Password-123!"),
            role="viewer",
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
    )
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            login = client.post(
                "/api/v1/auth/login",
                json={"email": "viewer@example.com", "password": "Strong-Viewer-Password-123!"},
            )
            assert login.status_code == 200
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            assert client.get("/api/v1/assets", headers=headers).status_code == 200
            denied = client.post(
                "/api/v1/incidents",
                headers=headers,
                json={
                    "title": "Viewer write access test",
                    "description": "This request must be rejected for a read-only account.",
                    "severity": "Low",
                    "asset_id": "NX-ASSET-001",
                    "asset_name": "prod-customer-data",
                },
            )
            assert denied.status_code == 403
            assert denied.json()["detail"] == "Viewer accounts have read-only access."
    finally:
        app.dependency_overrides.pop(get_db, None)
