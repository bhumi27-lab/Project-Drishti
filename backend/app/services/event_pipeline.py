"""What happens to one event once it is normalised: save, announce, hand to the Watcher.

Both the replayer (``/replay/*``) and live ingest (``POST /logs/ingest``) push their
events through ``EventPipeline.process``, so the two paths cannot drift apart: the
same row is stored, the same ``log`` message goes out on the WebSocket, and the same
Watcher-lite checks it.
"""

import logging
from collections.abc import Awaitable, Callable, Iterable
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool

from app.core.config import PROJECT_ROOT
from app.db.live_models import Log
from app.schemas.event import NormalizedEvent
from app.schemas.log import LogOut
from app.services.event_hub import EventHub, get_hub
from app.services.log_service import save_event

if TYPE_CHECKING:
    from app.agents.anomaly import AnomalyModel

log = logging.getLogger(__name__)

REPLAY_DIR = PROJECT_ROOT / "data" / "replay"
SIGMA_RULES_DIR = PROJECT_ROOT / "backend" / "app" / "scan_service" / "Rules"
ANOMALY_MODEL_PATH = PROJECT_ROOT / "data" / "models" / "watcher_iforest.joblib"  # scripts/train_iforest.py

EventHandler = Callable[[NormalizedEvent, LogOut], Awaitable[None]]


class EventPipeline:
    def __init__(self, session_factory: "sessionmaker[Session]", hub: EventHub, on_event: EventHandler | None = None,
                 on_reset: Callable[[], None] | None = None) -> None:
        self._session_factory = session_factory
        self._hub = hub
        self._on_event = on_event
        self._on_reset = on_reset

    def reset(self) -> None:
        """The stored data was deleted: the event handler drops what it remembers about it."""
        if self._on_reset is not None:
            self._on_reset()

    def persist(self, event: NormalizedEvent) -> LogOut:
        """Store one event (blocking; ``process`` runs it in a worker thread)."""
        with self._session_factory() as db:
            return LogOut.from_record(save_event(db, event))

    def existing_ids(self, ids: Iterable[UUID]) -> set[UUID]:
        """Which of these event ids are already stored (blocking)."""
        wanted = list(ids)
        if not wanted:
            return set()
        with self._session_factory() as db:
            return set(db.scalars(select(Log.id).where(Log.id.in_(wanted))))

    async def process(self, event: NormalizedEvent) -> LogOut:
        """Save, broadcast as a ``log`` message, then let the Watcher look at it.

        A storage error propagates. A Watcher error is logged and swallowed: a
        detection bug must not stop the stream or lose the event.
        """
        out = await run_in_threadpool(self.persist, event)
        self._hub.publish("log", out)
        if self._on_event is not None:
            try:
                await self._on_event(event, out)
            except Exception:
                log.exception("event handler failed for log %s", out.id)
        return out


def load_anomaly_model(path: Path = ANOMALY_MODEL_PATH) -> "AnomalyModel | None":
    """The Tier-2 Isolation Forest, or None (alerts then keep anomaly_score null) if it is missing or stale."""
    from app.agents.anomaly import AnomalyModel

    if not path.exists():
        log.warning("no anomaly model at %s; run scripts/train_iforest.py", path)
        return None
    try:
        return AnomalyModel.load(path)
    except Exception:
        log.exception("anomaly model %s cannot load; Tier 2 is off", path)
        return None


@lru_cache
def get_event_pipeline() -> EventPipeline:
    """The app's pipeline, wired to the Watcher (and through it to the investigation queue, if AUTO_INVESTIGATE).

    One instance, so replay and ingest share its alert merging.
    """
    from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest
    from app.db.session import SessionLocal  # lazy: needs the database settings
    from app.ingest.slicing import load_sigma_rules

    from app.core.config import get_settings

    hub = get_hub()
    rules = load_sigma_rules(SIGMA_RULES_DIR)
    if rules.failed:
        log.warning("%d Sigma rule(s) cannot load and are skipped: %s", len(rules.failed), ", ".join(rules.failed))
    on_alert = None
    if get_settings().AUTO_INVESTIGATE:
        from app.services.investigation_queue import get_investigation_queue

        on_alert = get_investigation_queue().on_alert
    watcher = WatcherLite(
        SessionLocal, hub, rules, fallback_techniques_from_manifest(REPLAY_DIR), anomaly=load_anomaly_model(), on_alert=on_alert
    )
    return EventPipeline(SessionLocal, hub, on_event=watcher.handle, on_reset=watcher.forget)
