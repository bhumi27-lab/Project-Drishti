"""My migrations (a7d41e9b3c52 logs + alerts, d2b8f41c6e07 rule_hits + mitre_hints, f1c3a9e7b204 correlation_key, b5e2c8d0a913 parsed GIN index) sit on top of Vedang's and change nothing of his."""

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.dialects.postgresql import JSONB

from app.db import models
from app.db.base import Base

VEDANG_REVISION = "c035b7fc1009"
MINE = "a7d41e9b3c52"  # logs + alerts
HINTS = "d2b8f41c6e07"  # alerts.rule_hits + alerts.mitre_hints
CORRELATION = "f1c3a9e7b204"  # alerts.correlation_key + index
PARSED_INDEX = "b5e2c8d0a913"  # GIN index on logs.parsed (ProcessGuid lookups)
VEDANG_TABLES = {"sigma_rules", "scans", "scan_rules", "campaigns", "incidents"}


def test_revision_chain(alembic_config) -> None:
    script = ScriptDirectory.from_config(alembic_config)
    assert script.get_heads() == [PARSED_INDEX]
    assert script.get_revision(PARSED_INDEX).down_revision == CORRELATION
    assert script.get_revision(CORRELATION).down_revision == HINTS
    assert script.get_revision(HINTS).down_revision == MINE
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
        "rule_hits", "mitre_hints", "correlation_key",
    }
    assert alerts["correlation_key"]["nullable"] is False
    index = {i["name"]: i["column_names"] for i in insp.get_indexes("alerts")}
    assert index["ix_alerts_host_correlation_last_seen"] == ["host", "correlation_key", "last_seen"]
    assert isinstance(alerts["event_ids"]["type"], JSONB)
    assert isinstance(alerts["rule_hits"]["type"], JSONB) and isinstance(alerts["mitre_hints"]["type"], JSONB)
    assert alerts["rule_hits"]["nullable"] is False and alerts["mitre_hints"]["nullable"] is False
    assert alerts["anomaly_score"]["nullable"] is True
    for col in ("created_at", "first_seen", "last_seen"):
        assert alerts[col]["type"].timezone is True

    assert [fk["referred_table"] for fk in insp.get_foreign_keys("logs")] == ["alerts"]
    with db_engine.connect() as conn:
        ddl = conn.execute(text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_logs_parsed_path'")).scalar()
    assert ddl is not None and "gin (parsed jsonb_path_ops)" in ddl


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


def test_hints_migration_fills_in_existing_alerts_and_downgrades_cleanly(db_engine, alembic_config, clean_db) -> None:
    try:
        command.downgrade(alembic_config, MINE)
        assert "rule_hits" not in {c["name"] for c in inspect(db_engine).get_columns("alerts")}
        with db_engine.begin() as conn:  # an alert written before the hints existed
            conn.execute(text(
                "INSERT INTO alerts (id, host, rule_title, rule_file, technique_id, severity, detection, status, first_seen, last_seen, event_ids, hit_count)"
                " VALUES (gen_random_uuid(), 'h1', 'Whoami Utility Execution', 't1033_whoami.yml', 'T1033', 'low', 'sigma', 'new', now(), now(), '[]', 3),"
                "        (gen_random_uuid(), 'h2', 'Some fallback', NULL, NULL, 'high', 'fallback', 'new', now(), now(), '[]', 1)"
            ))
        command.upgrade(alembic_config, HINTS)
        with db_engine.connect() as conn:
            rows = {r.host: r for r in conn.execute(text("SELECT host, rule_hits, mitre_hints FROM alerts"))}
        assert rows["h1"].mitre_hints == ["T1033"]
        (hit,) = rows["h1"].rule_hits
        assert hit == {"rule_id": None, "rule_file": "t1033_whoami.yml", "title": "Whoami Utility Execution", "level": "low",
                       "detection": "sigma", "techniques": ["T1033"], "tactics": [], "hits": 3}
        assert rows["h2"].mitre_hints == [] and rows["h2"].rule_hits[0]["techniques"] == []
    finally:
        command.upgrade(alembic_config, "head")
        with db_engine.begin() as conn:
            conn.execute(text("TRUNCATE alerts, logs CASCADE"))


def test_correlation_migration_keys_existing_alerts_and_downgrades_cleanly(db_engine, alembic_config, clean_db) -> None:
    try:
        command.downgrade(alembic_config, HINTS)
        assert "correlation_key" not in {c["name"] for c in inspect(db_engine).get_columns("alerts")}
        with db_engine.begin() as conn:  # alerts written before correlation existed
            conn.execute(text(
                "INSERT INTO alerts (id, host, rule_title, rule_file, technique_id, severity, detection, status, first_seen, last_seen, event_ids, hit_count)"
                " VALUES (gen_random_uuid(), 'h1', 'Lsass Memory Dump', 't1003_lsass_memdump.yml', 't1003.001', 'medium', 'sigma', 'new', now(), now(), '[]', 1),"
                "        (gen_random_uuid(), 'h2', 'No technique', 'x.yml', NULL, 'low', 'sigma', 'new', now(), now(), '[]', 1),"
                "        (gen_random_uuid(), 'h3', 'Bare fallback', NULL, NULL, 'low', 'fallback', 'new', now(), now(), '[]', 1)"
            ))
        command.upgrade(alembic_config, CORRELATION)
        with db_engine.connect() as conn:
            keys = dict(conn.execute(text("SELECT host, correlation_key FROM alerts")).all())
        assert keys == {"h1": "T1003", "h2": "rule:x.yml", "h3": "rule:Bare fallback"}
        command.downgrade(alembic_config, HINTS)
        insp = inspect(db_engine)
        assert "correlation_key" not in {c["name"] for c in insp.get_columns("alerts")}
        assert "ix_alerts_host_correlation_last_seen" not in {i["name"] for i in insp.get_indexes("alerts")}
    finally:
        command.upgrade(alembic_config, "head")
        with db_engine.begin() as conn:
            conn.execute(text("TRUNCATE alerts, logs CASCADE"))
