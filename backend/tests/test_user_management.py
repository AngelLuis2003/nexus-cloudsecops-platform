from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.database import User, get_db
from app.main import app
from app.security import get_current_user, hash_password


def _user(user_id: str, email: str, role: str) -> User:
    return User(
        id=user_id,
        email=email,
        password_hash=hash_password("Strong-Test-Password-123!"),
        role=role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )


def test_admin_can_manage_accounts_and_changes_are_audited(isolated_db_session, monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-characters-long")
    admin = _user("admin-user", "admin@example.com", "admin")
    isolated_db_session.add(admin)
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            login = client.post("/api/v1/auth/login", json={"email": admin.email, "password": "Strong-Test-Password-123!"})
            assert login.status_code == 200
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            created = client.post(
                "/api/v1/users",
                headers=headers,
                json={"email": "new.viewer@example.com", "password": "Another-Strong-Password-123!", "role": "viewer"},
            )
            assert created.status_code == 201
            assert created.json()["role"] == "viewer"
            assert "password_hash" not in created.json()

            changed = client.patch(
                f"/api/v1/users/{created.json()['id']}",
                headers=headers,
                json={"role": "analyst"},
            )
            assert changed.status_code == 200
            assert changed.json()["role"] == "analyst"

            audit = client.get("/api/v1/audit-events?module=identity", headers=headers)
            assert audit.status_code == 200
            assert len(audit.json()) == 2
            assert all(item["actor"] == "admin@example.com" for item in audit.json())
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_non_admin_cannot_manage_users(isolated_db_session, monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-characters-long")
    isolated_db_session.add(_user("analyst-user", "analyst@example.com", "analyst"))
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            login = client.post("/api/v1/auth/login", json={"email": "analyst@example.com", "password": "Strong-Test-Password-123!"})
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
            assert client.get("/api/v1/users", headers=headers).status_code == 403
            assert client.post(
                "/api/v1/users",
                headers=headers,
                json={"email": "blocked@example.com", "password": "Another-Strong-Password-123!", "role": "viewer"},
            ).status_code == 403
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_last_active_admin_cannot_be_demoted_or_disabled(isolated_db_session, monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "test-secret-key-that-is-at-least-32-characters-long")
    admin = _user("sole-admin", "admin@example.com", "admin")
    isolated_db_session.add(admin)
    isolated_db_session.commit()

    def override_get_db():
        yield isolated_db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(app) as client:
            login = client.post("/api/v1/auth/login", json={"email": admin.email, "password": "Strong-Test-Password-123!"})
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
            denied = client.patch("/api/v1/users/sole-admin", headers=headers, json={"is_active": False})
            assert denied.status_code == 409
    finally:
        app.dependency_overrides.pop(get_db, None)
