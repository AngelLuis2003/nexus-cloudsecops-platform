import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from app import main


def test_readiness_returns_ready_when_database_is_available():
    with TestClient(main.app) as client:
        response = client.get("/api/health/ready")

    assert response.status_code == 200
    assert response.json()["status"] == "ready"
    assert response.json()["service"] == "nexus-api"


def test_readiness_returns_503_when_database_is_unavailable(monkeypatch):
    with TestClient(main.app) as client:
        def fail_connection():
            raise SQLAlchemyError("database unavailable")

        monkeypatch.setattr(main.engine, "connect", fail_connection)
        response = client.get("/api/health/ready")

    assert response.status_code == 503
    assert response.json()["detail"] == "Database unavailable"
