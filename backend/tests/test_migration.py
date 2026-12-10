"""The logs + alerts migration (a7d41e9b3c52) sits on top of Vedang's and changes nothing of his."""

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect
from sqlalchemy.dialects.postgresql import JSONB

from app.db import models
from app.db.base import Base

VEDANG_REVISION = "c035b7fc1009"
MINE = "a7d41e9b3c52"
VEDANG_TABLES = {"sigma_rules", "scans", "scan_rules", "campaigns", "incidents"}


def test_revision_chain(alembic_config) -> None:
    script = ScriptDirectory.from_config(alembic_config)
    assert script.get_heads() == [MINE]
    assert script.get_revision(MINE).down_revision == VEDANG_REVISION
    assert script.get_revision(VEDANG_REVISION).down_revision is None


def test_upgrade_creates_logs_and_alerts(db_engine) -> None:
    insp = inspect(db_engine)
    assert {"logs", "alerts"} <= set(insp.get_table_names())

    logs = {c["name"]: c for c in insp.get_columns("logs")}
    assert set(logs) == {
        "id", "timestamp", "host", "event_id", "process", "parent_process", "command_line", "user",
        "src_ip", "dst_ip", "raw", "parsed", "scenario", "alert_id", "created_at",
    }
    assert isinstance(logs["parsed"]["type"], JSONB)
    assert logs["timestamp"]["type"].timezone is True and logs["timestamp"]["nullable"] is False
    assert logs["alert_id"]["nullable"] is True

    alerts = {c["name"]: c for c in insp.get_columns("alerts")}
    assert set(alerts) == {
        "id", "created_at", "host", "rule_title", "rule_file", "technique_id", "technique_name", "severity",
        "detection", "anomaly_score", "status", "first_seen", "last_seen", "event_ids", "hit_count", "scenario",
    }
    assert isinstance(alerts["event_ids"]["type"], JSONB)
    assert alerts["anomaly_score"]["nullable"] is True
    for col in ("created_at", "first_seen", "last_seen"):
        assert alerts[col]["type"].timezone is True

    assert [fk["referred_table"] for fk in insp.get_foreign_keys("logs")] == ["alerts"]


def test_vedangs_tables_are_untouched(db_engine) -> None:
    insp = inspect(db_engine)
    assert VEDANG_TABLES <= set(insp.get_table_names())
    for table in VEDANG_TABLES:
        in_db = {c["name"] for c in insp.get_columns(table)}
        assert in_db == set(Base.metadata.tables[table].columns.keys()), table
    assert models.Incident.__tablename__ == "incidents"


def test_models_match_the_migration(db_engine) -> None:
    with db_engine.connect() as conn:
        diffs = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    mine = [d for d in diffs if "'logs'" in repr(d) or "'alerts'" in repr(d)]
    assert mine == []


def test_downgrade_removes_only_my_tables(db_engine, alembic_config) -> None:
    try:
        command.downgrade(alembic_config, VEDANG_REVISION)
        tables = set(inspect(db_engine).get_table_names())
        assert not ({"logs", "alerts"} & tables)
        assert VEDANG_TABLES <= tables
    finally:
        command.upgrade(alembic_config, "head")
    assert {"logs", "alerts"} <= set(inspect(db_engine).get_table_names())
