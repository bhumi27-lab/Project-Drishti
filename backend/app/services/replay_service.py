"""Replay recorded attacks as if they were happening now (docs/PROJECT_PLAN.md 7.7).

``POST /replay/scenario`` loads one slice from ``data/replay/`` (see
``manifest.yaml``) and plays its events one by one: each is re-stamped with the
current time, saved to PostgreSQL, announced on the WebSocket as a ``log`` event
and handed to ``on_event`` (the Watcher, from milestone 2).

Pacing keeps the original gaps between events divided by ``speed``, with each gap
capped at ``MAX_GAP_SECONDS``. A very short attack is stretched to at least
``min_duration`` seconds (an equal pause between events) so a human can watch it.

The replayer honours the Bouncer: an event a simulated block would have stopped is
dropped before it is stored (``services/containment_service.py``), and counted.
"""

import asyncio
import logging
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from sqlalchemy.orm import Session, sessionmaker

from starlette.concurrency import run_in_threadpool

from app.ingest.normalize import normalize_file
from app.schemas.event import NormalizedEvent
from app.schemas.event import SCENARIO_BACKGROUND
from app.schemas.replay import ReplayRunOut, ReplayStartRequest, ReplayStatusOut, ScenarioInfo
from app.services.containment_service import ContainmentFilter
from app.services.event_hub import EventHub, get_hub
from app.services.event_pipeline import REPLAY_DIR, EventHandler, EventPipeline, get_event_pipeline

log = logging.getLogger(__name__)

MAX_GAP_SECONDS = 2.0
ATTACK_MIN_SPEED = 10.0  # inside the loop, attacks play at least this fast (their gaps are capped at MAX_GAP_SECONDS anyway)
LOOP_PAUSE_SECONDS = 0.05  # between slices, so a very high speed cannot spin the loop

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
    dropped: int = 0  # stopped by a simulated block, never stored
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
            played=self.played,
            dropped=self.dropped,
        )


class LoopAlreadyRunning(RuntimeError):
    """``/replay/start`` while a loop is already running."""


@dataclass
class LoopRun:
    """The replay loop's settings and counters (there is at most one running)."""

    speed: float
    attack_every: int
    scenarios: list[str]
    max_slices: int | None
    attack_min_duration: float
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    state: Literal["running", "stopped", "done", "failed"] = "running"
    slices_played: int = 0
    attacks_played: int = 0
    events_played: int = 0
    events_dropped: int = 0
    current: str | None = None
    last_attack: str | None = None
    error: str | None = None
    task: "asyncio.Task[None] | None" = field(default=None, repr=False)


class ReplayService:
    def __init__(
        self,
        session_factory: "sessionmaker[Session]",
        hub: EventHub,
        replay_dir: Path = REPLAY_DIR,
        on_event: EventHandler | None = None,
        pipeline: EventPipeline | None = None,
    ) -> None:
        self.pipeline = pipeline or EventPipeline(session_factory, hub, on_event)  # save + broadcast + Watcher
        self.containment = ContainmentFilter(session_factory)
        self._dir = replay_dir
        self.runs: dict[str, ReplayRun] = {}
        self.loop_run: LoopRun | None = None  # the current or most recent loop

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

    async def _stream(self, events: list[NormalizedEvent], delays: list[float], on_played: Callable[[], None],
                      on_dropped: Callable[[], None]) -> None:
        """Play events on their schedule: each is re-stamped to now and goes through the shared pipeline.

        Unless a simulated block stops it: then it is counted and goes nowhere.
        """
        loop = asyncio.get_running_loop()
        start = loop.time()
        due = 0.0
        for event, delay in zip(events, delays):
            due += delay
            wait = start + due - loop.time()  # absolute schedule: no drift from slow inserts
            if wait > 0:
                await asyncio.sleep(wait)
            reason = None if self.containment.nothing_blocked() else await run_in_threadpool(self.containment.reason_to_drop, event)
            if reason is not None:
                log.debug("replay dropped an event of %s: %s", event.host, reason)
                on_dropped()
                continue
            in_flight = asyncio.ensure_future(self.pipeline.process(event.model_copy(update={"timestamp": datetime.now(UTC)})))
            try:
                await asyncio.shield(in_flight)
            except asyncio.CancelledError:
                # Stopped mid-event: let this one finish (stored, broadcast, checked) and count it, then stop.
                # Otherwise an event could be stored but not counted, or stored but never seen by the Watcher.
                await in_flight
                on_played()
                raise
            on_played()

    async def _play(self, run: ReplayRun, events: list[NormalizedEvent], delays: list[float]) -> None:
        def played() -> None:
            run.played += 1

        def dropped() -> None:
            run.dropped += 1

        try:
            await self._stream(events, delays, played, dropped)
            run.status = "done"
        except asyncio.CancelledError:
            run.status = "cancelled"
            raise
        except Exception as exc:
            run.status = "failed"
            run.error = str(exc)
            log.exception("replay %s (%s) failed", run.run_id, run.scenario)

    # --- the loop (/replay/start, /stop, /status) ----------------------------------------

    def start_loop(self, req: ReplayStartRequest) -> LoopRun:
        """Start the background loop. One at a time. Must run inside the event loop."""
        if self.loop_run is not None and self.loop_run.state == "running":
            raise LoopAlreadyRunning("a replay loop is already running; stop it first")
        manifest = self._manifest()
        backgrounds = list(manifest.get("background") or [])
        if not backgrounds:
            raise ReplayDataError("the manifest has no background slices. Run scripts/slice_logs.py")
        known = {s["scenario"]: s for s in manifest["scenarios"]}
        wanted = req.scenarios if req.scenarios is not None else list(known)
        for name in wanted:
            if name not in known:
                raise ScenarioNotFound(name)
        attacks = [known[n] for n in wanted]
        for entry in [*backgrounds, *attacks]:
            if not (self._dir / entry["file"]).is_file():
                raise ReplayDataError(f"slice file missing: {self._dir / entry['file']}")

        st = LoopRun(
            speed=req.speed,
            attack_every=req.attack_every_slices,
            scenarios=wanted,
            max_slices=req.max_slices,
            attack_min_duration=req.attack_min_duration_seconds,
        )
        self.loop_run = st
        st.task = asyncio.get_running_loop().create_task(self._run_loop(st, backgrounds, attacks))
        return st

    async def stop_loop(self) -> LoopRun | None:
        """Stop the loop (if any) and wait until it has. Events already played stay stored."""
        st = self.loop_run
        if st is not None and st.task is not None and not st.task.done():
            st.task.cancel()
            await asyncio.gather(st.task, return_exceptions=True)
        return st

    async def _run_loop(self, st: LoopRun, backgrounds: list[dict], attacks: list[dict]) -> None:
        since_attack = bg_i = atk_i = 0
        try:
            while st.max_slices is None or st.slices_played < st.max_slices:
                is_attack = bool(attacks) and st.attack_every > 0 and since_attack >= st.attack_every
                if is_attack:
                    entry, label = attacks[atk_i % len(attacks)], attacks[atk_i % len(attacks)]["scenario"]
                    atk_i += 1
                    since_attack = 0
                    speed, min_duration = max(st.speed, ATTACK_MIN_SPEED), st.attack_min_duration
                else:
                    entry, label = backgrounds[bg_i % len(backgrounds)], SCENARIO_BACKGROUND
                    bg_i += 1
                    since_attack += 1
                    speed, min_duration = st.speed, 0.0

                events = await run_in_threadpool(lambda: list(normalize_file(self._dir / entry["file"], scenario=label)))
                delays = plan_delays([e.timestamp.timestamp() for e in events], speed, min_duration)
                st.current = label if is_attack else f"background ({entry['host']})"

                def played() -> None:
                    st.events_played += 1

                def dropped() -> None:
                    st.events_dropped += 1

                await self._stream(events, delays, played, dropped)
                st.slices_played += 1
                if is_attack:
                    st.attacks_played += 1
                    st.last_attack = label
                await asyncio.sleep(LOOP_PAUSE_SECONDS)
            st.state = "done"
        except asyncio.CancelledError:
            st.state = "stopped"
            raise
        except Exception as exc:
            st.state = "failed"
            st.error = str(exc)
            log.exception("replay loop failed")
        finally:
            st.current = None

    def loop_status(self) -> ReplayStatusOut:
        st = self.loop_run
        single = sum(1 for r in self.runs.values() if r.status == "running")
        if st is None:
            return ReplayStatusOut(running=False, state="idle", single_runs_active=single)
        return ReplayStatusOut(
            running=st.state == "running",
            state=st.state,
            speed=st.speed,
            attack_every_slices=st.attack_every,
            scenarios=st.scenarios,
            started_at=st.started_at,
            slices_played=st.slices_played,
            attacks_played=st.attacks_played,
            events_played=st.events_played,
            events_dropped=st.events_dropped,
            current=st.current,
            last_attack=st.last_attack,
            error=st.error,
            single_runs_active=single,
        )

    async def reset(self) -> None:
        """Stop every replay and forget its counters and the processes it dropped (Reset demo data)."""
        await self.shutdown()
        self.runs.clear()
        self.loop_run = None
        self.containment.forget()

    async def shutdown(self) -> None:
        tasks = [r.task for r in self.runs.values() if r.task is not None and not r.task.done()]
        if self.loop_run is not None and self.loop_run.task is not None and not self.loop_run.task.done():
            tasks.append(self.loop_run.task)
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@lru_cache
def get_replay_service() -> ReplayService:
    """The app's replay service, on the shared pipeline (so every replayed event is checked by the Watcher)."""
    from app.db.session import SessionLocal  # lazy: needs the database settings

    pipeline = get_event_pipeline()
    return ReplayService(SessionLocal, get_hub(), pipeline=pipeline)
