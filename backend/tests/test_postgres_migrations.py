import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text


@pytest.mark.skipif(
    not os.getenv("POSTGRES_TEST_DATABASE_URL"),
    reason="PostgreSQL migration test requires POSTGRES_TEST_DATABASE_URL",
)
def test_baseline_migration_creates_expected_postgresql_schema(monkeypatch):
    database_url = os.environ["POSTGRES_TEST_DATABASE_URL"]
    monkeypatch.setenv("DATABASE_URL", database_url)

    config_path = Path(__file__).resolve().parents[1] / "alembic.ini"
    config = Config(str(config_path))

    command.upgrade(config, "head")

    engine = create_engine(database_url)
    try:
        inspector = inspect(engine)
        assert {"alembic_version", "nexus_records", "nexus_users"}.issubset(
            set(inspector.get_table_names())
        )
        assert [column["name"] for column in inspector.get_columns("nexus_records")] == [
            "module",
            "record_id",
            "payload",
        ]
        assert [column["name"] for column in inspector.get_columns("nexus_users")] == [
            "id",
            "email",
            "password_hash",
            "role",
            "is_active",
            "created_at",
        ]

        email_indexes = inspector.get_indexes("nexus_users")
        assert len(email_indexes) == 1
        assert email_indexes[0]["name"] == "ix_nexus_users_email"
        assert email_indexes[0]["column_names"] == ["email"]
        assert bool(email_indexes[0]["unique"]) is True

        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0001_baseline"
    finally:
        engine.dispose()
