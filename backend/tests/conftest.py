import pytest
from types import SimpleNamespace

from app.main import app
from app.security import get_current_user
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base


@pytest.fixture
def isolated_db_session():
    """Provide a clean in-memory SQLite database for each test."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()

    try:
        yield db
    finally:
        db.rollback()
        db.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture(autouse=True)
def authenticated_api_user():
    """Keep existing API integration tests authenticated by default."""
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(
        id="test-user-0001", email="qa@nexus.local", role="admin", is_active=True
    )
    yield
    app.dependency_overrides.pop(get_current_user, None)
