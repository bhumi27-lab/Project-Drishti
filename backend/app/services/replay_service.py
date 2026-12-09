"""Replay recorded attacks as if they were happening now (docs/PROJECT_PLAN.md 7.7).

``POST /replay/scenario`` loads one slice from ``data/replay/`` (see
``manifest.yaml``) and plays its events one by one: each is re-stamped with the
current time, saved to PostgreSQL, announced on the WebSocket as a ``log`` event
and handed to ``on_event`` (the Watcher, from milestone 2).

Pacing keeps the original gaps between events divided by ``speed``, with each gap
capped at ``MAX_GAP_SECONDS``. A very short attack is stretched to at least
``min_duration`` seconds (an equal pause between events) so a human can watch it.
"""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool

from app.core.config import PROJECT_ROOT
from app.ingest.normalize import normalize_file
from app.schemas.event import NormalizedEvent
from app.schemas.log import LogOut
from app.schemas.replay import ReplayRunOut, ScenarioInfo
from app.services.event_hub import EventHub, get_hub
from app.services.log_service import save_event

log = logging.getLogger(__name__)

REPLAY_DIR = PROJECT_ROOT / "data" / "replay"
MAX_GAP_SECONDS = 2.0
SIGMA_RULES_DIR = PROJECT_ROOT / "backend" / "app" / "scan_service" / "Rules"

EventHandler = Callable[[NormalizedEvent, LogOut], Awaitable[None]]
RunStatus = Literal["running", "done", "failed", "cancelled"]


class ScenarioNotFound(KeyError):
    """The scenario id is not in the manifest."""


class ReplayDataError(RuntimeError):
    """The manifest or a slice file is missing or unreadable."""


def plan_delays(
    times: Sequence[float], speed: float, min_duration: float = 0.0, max_gap: float = MAX_GAP_SECONDS
) -> list[float]:
    """Seconds to wait before each event (the first is 0).

    Original gap / speed, capped at ``max_gap``. If the whole replay would be
    shorter than ``min_duration``, the missing time is added as an equal pause
    before every event: the recording's own rhythm stays, but events never arrive
    as one blob followed by silence (real attack slices are very bursty).
    """
    if not times:
        return []
    delays = [0.0] + [min(max(b - a, 0.0) / speed, max_gap) for a, b in zip(times, times[1:])]
    missing = min_duration - sum(delays)
    if missing > 0 and len(delays) > 1:
        pause = missing / (len(delays) - 1)
        delays = [0.0] + [d + pause for d in delays[1:]]
    return delays


@dataclass
class ReplayRun:
    run_id: str
    scenario: str
    name: str
    host: str
    total: int
    speed: float
    duration: float
    status: RunStatus = "running"
    played: int = 0
    error: str | None = None
    task: "asyncio.Task[None] | None" = field(default=None, repr=False)

    def to_out(self) -> ReplayRunOut:
        return ReplayRunOut(
            run_id=self.run_id,
            scenario=self.scenario,
            name=self.name,
            host=self.host,
            events=self.total,
            speed=self.speed,
            duration_seconds=round(self.duration, 2),
            status=self.status,
        )


class ReplayService:
    def __init__(
        self,
        session_factory: "sessionmaker[Session]",
        hub: EventHub,
        replay_dir: Path = REPLAY_DIR,
        on_event: EventHandler | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._hub = hub
        self._dir = replay_dir
        self._on_event = on_event
        self.runs: dict[str, ReplayRun] = {}

    # --- manifest --------------------------------------------------------------

    def _manifest(self) -> dict:
        path = self._dir / "manifest.yaml"
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ReplayDataError(f"cannot read {path}: {exc}. Run scripts/slice_logs.py") from exc
        if not isinstance(data, dict) or not isinstance(data.get("scenarios"), list):
            raise ReplayDataError(f"{path} has no 'scenarios' list")
        return data

    def list_scenarios(self) -> list[ScenarioInfo]:
        return [
            ScenarioInfo(
                scenario=s["scenario"],
                name=s["name"],
                events=s["events"],
                host=s["host"],
                anchor=s["anchor"],
                expected_route=s["expected_route"],
            )
            for s in self._manifest()["scenarios"]
        ]

    # --- running ---------------------------------------------------------------

    def start_scenario(self, scenario: str, speed: float, min_duration: float) -> ReplayRun:
        """Load the slice and start playing it in the background. Must run inside the event loop."""
        entry = next((s for s in self._manifest()["scenarios"] if s["scenario"] == scenario), None)
        if entry is None:
            raise ScenarioNotFound(scenario)
        path = self._dir / entry["file"]
        try:
            events = list(normalize_file(path, scenario=scenario))
        except (OSError, ValueError) as exc:
            raise ReplayDataError(f"cannot read slice {path}: {exc}") from exc
        if not events:
            raise ReplayDataError(f"slice {path} has no events")

        delays = plan_delays([e.timestamp.timestamp() for e in events], speed, min_duration)
        run = ReplayRun(
            run_id=uuid.uuid4().hex[:12],
            scenario=scenario,
            name=entry["name"],
            host=entry["host"],
            total=len(events),
            speed=speed,
            duration=sum(delays),
        )
        self.runs[run.run_id] = run
        run.task = asyncio.get_running_loop().create_task(self._play(run, events, delays))
        return run

    async def _play(self, run: ReplayRun, events: list[NormalizedEvent], delays: list[float]) -> None:
        loop = asyncio.get_running_loop()
        start = loop.time()
        due = 0.0
        try:
            for event, delay in zip(events, delays):
                due += delay
                wait = start + due - loop.time()  # absolute schedule: no drift from slow inserts
                if wait > 0:
                    await asyncio.sleep(wait)
                stamped = event.model_copy(update={"timestamp": datetime.now(UTC)})
                out = await run_in_threadpool(self._persist, stamped)
                self._hub.publish("log", out)
                if self._on_event is not None:
                    try:
                        await self._on_event(stamped, out)
                    except Exception:  # a Watcher bug must not stop the replay
                        log.exception("event handler failed for log %s", out.id)
                run.played += 1
            run.status = "done"
        except asyncio.CancelledError:
            run.status = "cancelled"
            raise
        except Exception as exc:
            run.status = "failed"
            run.error = str(exc)
            log.exception("replay %s (%s) failed", run.run_id, run.scenario)

    def _persist(self, event: NormalizedEvent) -> LogOut:
        with self._session_factory() as db:
            return LogOut.from_record(save_event(db, event))

    async def shutdown(self) -> None:
        tasks = [r.task for r in self.runs.values() if r.task is not None and not r.task.done()]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@lru_cache
def get_replay_service() -> ReplayService:
    """The app's replay service, wired to the Watcher: every replayed event is checked for detections."""
    from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest
    from app.db.session import SessionLocal  # lazy: needs the database settings
    from app.ingest.slicing import load_sigma_rules

    hub = get_hub()
    rules = load_sigma_rules(SIGMA_RULES_DIR)
    if rules.failed:
        log.warning("%d Sigma rule(s) cannot load and are skipped: %s", len(rules.failed), ", ".join(rules.failed))
    watcher = WatcherLite(SessionLocal, hub, rules, fallback_techniques_from_manifest(REPLAY_DIR))
    return ReplayService(SessionLocal, hub, on_event=watcher.handle)
