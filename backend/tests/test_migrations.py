from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_baseline_migration_creates_expected_schema(tmp_path, monkeypatch):
    # The CI environment sets DATABASE_URL for application tests.
    # This migration test must use its own isolated SQLite database.
    monkeypatch.delenv("DATABASE_URL", raising=False)

    database_path = tmp_path / "migration-test.db"
    config_path = Path(__file__).resolve().parents[1] / "alembic.ini"
    config = Config(str(config_path))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{database_path}")

    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{database_path}")
    inspector = inspect(engine)

    assert set(inspector.get_table_names()) == {
        "alembic_version",
        "nexus_records",
        "nexus_users",
    }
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

    engine.dispose()
