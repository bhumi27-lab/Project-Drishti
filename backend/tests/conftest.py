"""Shared test setup.

Database tests run against a separate database (``drishti_test`` on the same
PostgreSQL server) that is created and migrated on demand. The real ``drishti``
database is never touched. They are skipped when PostgreSQL is not reachable
(start it with ``docker compose up -d postgres``).
"""

import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent

# Must happen before any `app` import: settings are read once.
if not (ROOT / ".env").exists():  # CI / fresh clone without a .env
    os.environ.setdefault("POSTGRES_USER", "drishti")
    os.environ.setdefault("POSTGRES_PASSWORD", "drishti")
os.environ["POSTGRES_DB"] = os.environ.get("TEST_POSTGRES_DB", "drishti_test")
# The app must never start real investigations in tests (they would call the configured LLM). Tests that
# need the queue build their own, with a fake LLM.
os.environ["AUTO_INVESTIGATE"] = "false"


@pytest.fixture(scope="session")
def db_engine():
    """Engine for the test database, created and migrated to head."""
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import OperationalError

    from app.core.config import get_settings

    settings = get_settings()
    assert settings.POSTGRES_DB.endswith("_test"), "tests must never run against the real database"
    url = make_url(settings.DATABASE_URL)
    try:
        admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
        with admin.connect() as conn:
            if not conn.execute(text("select 1 from pg_database where datname = :n"), {"n": url.database}).scalar():
                conn.execute(text(f'create database "{url.database}"'))
        admin.dispose()
    except OperationalError as exc:
        pytest.skip(f"PostgreSQL not reachable ({exc.orig.__class__.__name__}); run `docker compose up -d postgres`")

    cfg = Config()  # no ini file: keeps Alembic from reconfiguring logging
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    command.upgrade(cfg, "head")

    engine = create_engine(url)
    yield engine
    engine.dispose()


@pytest.fixture
def alembic_config() -> "Config":  # noqa: F821
    from alembic.config import Config

    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    return cfg


@pytest.fixture
def clean_db(db_engine) -> Iterator[None]:
    """Empty logs and alerts before the test."""
    from sqlalchemy import text

    with db_engine.begin() as conn:
        conn.execute(text("TRUNCATE alerts, logs RESTART IDENTITY CASCADE"))
    yield


@pytest.fixture
def hub():
    from app.services.event_hub import EventHub

    return EventHub()


@pytest.fixture(scope="session")
def sigma_rules():
    """The Sigma rules, loaded once (loading takes about a second)."""
    from app.ingest.slicing import load_sigma_rules
    from app.services.event_pipeline import SIGMA_RULES_DIR

    return load_sigma_rules(SIGMA_RULES_DIR)


@pytest.fixture
def watcher(hub, sigma_rules):
    from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest
    from app.db.session import SessionLocal
    from app.services.event_pipeline import REPLAY_DIR

    return WatcherLite(SessionLocal, hub, sigma_rules, fallback_techniques_from_manifest(REPLAY_DIR))


@pytest.fixture
def replay_service(hub, watcher):
    """A replay service of its own (own hub, own watcher), so tests do not share state."""
    from app.db.session import SessionLocal
    from app.services.replay_service import ReplayService

    return ReplayService(SessionLocal, hub, on_event=watcher.handle)


@pytest.fixture
def api_client(hub, replay_service) -> Iterator["TestClient"]:  # noqa: F821
    """App client without a database requirement (the service is only created, not used)."""
    from fastapi.testclient import TestClient

    from app.main import app
    from app.services.event_hub import get_hub
    from app.services.event_pipeline import get_event_pipeline
    from app.services.replay_service import get_replay_service

    app.dependency_overrides[get_hub] = lambda: hub
    app.dependency_overrides[get_replay_service] = lambda: replay_service
    app.dependency_overrides[get_event_pipeline] = lambda: replay_service.pipeline  # ingest shares replay's pipeline
    with TestClient(app) as client:  # `with` keeps one event loop alive, so replay tasks keep running
        yield client
    app.dependency_overrides.clear()


@pytest.fixture
def client(clean_db, api_client):
    """App client + empty database."""
    return api_client


def wait_until(predicate: Callable[[], bool], timeout: float = 20.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


@pytest.fixture(autouse=True)
def _env_settings() -> Iterator[None]:
    """Every test starts and ends on the .env settings (the dashboard's runtime changes are process-wide)."""
    from app.services.runtime_settings import reset_settings

    reset_settings()
    yield
    reset_settings()
