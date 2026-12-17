"""Where a paused graph lives: LangGraph checkpoints in our PostgreSQL.

Every step is saved, so an incident waiting for an analyst (or cut off mid-run) carries
on after a restart. ``langgraph-checkpoint-postgres`` creates and migrates its own four
tables (``checkpoints``, ``checkpoint_blobs``, ``checkpoint_writes``,
``checkpoint_migrations``); Alembic ignores them (alembic/env.py).
"""

from functools import lru_cache

from langgraph.checkpoint.postgres import PostgresSaver
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.core.config import Settings, get_settings

CONNECT_TIMEOUT_SECONDS = 10.0


def _conninfo(s: Settings) -> str:
    return make_conninfo(host=s.POSTGRES_HOST, port=s.POSTGRES_PORT, dbname=s.POSTGRES_DB,
                         user=s.POSTGRES_USER, password=s.POSTGRES_PASSWORD)


def open_checkpointer(settings: Settings | None = None) -> PostgresSaver:
    """A checkpointer on its own small connection pool, tables ready. Close it with ``close_checkpointer``."""
    pool: ConnectionPool = ConnectionPool(
        _conninfo(settings or get_settings()),
        min_size=1,
        max_size=4,
        timeout=CONNECT_TIMEOUT_SECONDS,
        open=True,
        check=ConnectionPool.check_connection,  # survive a PostgreSQL restart
        kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},  # what PostgresSaver needs
    )
    saver = PostgresSaver(pool)  # type: ignore[arg-type]
    try:
        saver.setup()  # idempotent
    except Exception:
        pool.close()
        raise
    return saver


def close_checkpointer(saver: PostgresSaver) -> None:
    saver.conn.close()


@lru_cache(maxsize=1)
def get_checkpointer() -> PostgresSaver:
    """The app's one checkpointer."""
    return open_checkpointer()
