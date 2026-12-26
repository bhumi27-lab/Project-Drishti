"""Automatic investigations: each new alert gets one incident, run through a small queue.

- One per alert, never per event: a later hit that updates the alert is ignored here (and
  the database refuses a second incident for an alert anyway).
- It starts once the alert has had no new hit for ``AUTO_INVESTIGATE_DELAY_SECONDS`` (but at
  most ``MAX_WAIT_FACTOR`` times that after the first hit), so the Detective sees the whole
  burst, however long the attack takes.
- ``AUTO_INVESTIGATE_WORKERS`` at a time (default 1), so a replay cannot fire LLM calls
  faster than they are answered, or past Nemotron's rate limit.
- The incident row is written at once, so the queue survives a restart: ``start`` picks up
  every incident that was queued or cut off mid-run.
- A run that fails ends with a person, the reason on record; it never takes an action.

Workers are daemon threads: the graph is synchronous, and a shutdown must not wait for a
slow LLM. An incident cut off that way continues after the next start.
"""

import logging
import queue
import threading
import time
import uuid
from collections.abc import Callable
from functools import lru_cache

from starlette.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.schemas.alert import AlertOut
from app.services.incident_service import IncidentBusy, IncidentGone, IncidentService

log = logging.getLogger(__name__)

MAX_WAIT_FACTOR = 5  # an alert that keeps getting hits is investigated after at most this many delays


class InvestigationQueue:
    def __init__(self, service_factory: Callable[[], IncidentService], *, workers: int = 1, delay_seconds: float = 10.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._service_factory = service_factory
        self._service: IncidentService | None = None
        self._workers = workers
        self._delay = delay_seconds
        self._clock = clock
        self._queue: queue.Queue[tuple[float, uuid.UUID]] = queue.Queue()
        self._seen: set[uuid.UUID] = set()  # alerts already handled by this process
        self._hits: dict[uuid.UUID, tuple[float, float]] = {}  # alert -> (first, last) hit time, while its incident waits
        self._alert_of: dict[uuid.UUID, uuid.UUID] = {}  # waiting incident -> its alert
        self._lock = threading.Lock()
        self._idle = threading.Condition()
        self._pending = 0  # queued or running
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def service(self) -> IncidentService:
        """Built on first use (it connects to PostgreSQL and loads the LLM provider), once."""
        with self._lock:
            if self._service is None:
                self._service = self._service_factory()
            return self._service

    # --- in ------------------------------------------------------------------------

    async def on_alert(self, alert: AlertOut) -> None:
        """The Watcher's hook: called for every new or updated alert."""
        if alert.id in self._seen:  # the common case, an update: no database round trip
            if alert.id in self._hits:
                self._hits[alert.id] = (self._hits[alert.id][0], self._clock())
            return
        try:
            await run_in_threadpool(self.submit, alert.id)
        except Exception:
            log.exception("could not queue an investigation for alert %s", alert.id)

    def submit(self, alert_id: uuid.UUID) -> uuid.UUID | None:
        """Open an incident for the alert and queue it. None if the alert already has one (blocking)."""
        with self._lock:
            if alert_id in self._seen:
                return None
            self._seen.add(alert_id)
        try:
            incident_id = self.service().open_new(alert_id)
        except Exception:
            with self._lock:
                self._seen.discard(alert_id)  # not handled: the next hit tries again
            raise
        if incident_id is None:
            return None
        now = self._clock()
        with self._lock:
            self._hits[alert_id] = (now, now)
            self._alert_of[incident_id] = alert_id
        self._put(incident_id, now + self._delay)
        log.info("investigation %s queued for alert %s", incident_id, alert_id)
        return incident_id

    def _put(self, incident_id: uuid.UUID, due: float) -> None:
        with self._idle:
            self._pending += 1
        self._queue.put((due, incident_id))

    # --- workers -------------------------------------------------------------------

    def start(self) -> None:
        """Start the workers and queue what a restart cut off (in the background: no waiting on the database here)."""
        self._stop.clear()
        for i in range(self._workers):
            t = threading.Thread(target=self._work, name=f"investigation-worker-{i}", daemon=True)
            t.start()
            self._threads.append(t)
        threading.Thread(target=self._recover, name="investigation-recovery", daemon=True).start()

    def _recover(self) -> None:
        try:
            unfinished = self.service().unfinished()
        except Exception:
            log.exception("could not look for unfinished investigations")
            return
        for incident_id in unfinished:
            self._put(incident_id, self._clock())
        if unfinished:
            log.info("%d unfinished investigation(s) queued again", len(unfinished))

    def _work(self) -> None:
        while not self._stop.is_set():
            try:
                due, incident_id = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                wait = due - self._clock()
                if wait > 0 and self._stop.wait(wait):
                    return  # stopping; the incident is picked up after the next start
                ready = self._ready_at(incident_id)
                if ready > self._clock():  # the alert got more hits meanwhile: wait for it to go quiet
                    self._put(incident_id, ready)
                    continue
                self.process(incident_id)
            finally:
                with self._idle:
                    self._pending -= 1
                    self._idle.notify_all()

    def _ready_at(self, incident_id: uuid.UUID) -> float:
        """When the alert counts as quiet: ``delay`` after its last hit, capped after its first. Unknown alerts are ready."""
        with self._lock:
            alert_id = self._alert_of.get(incident_id)
            first, last = self._hits.get(alert_id, (float("-inf"), float("-inf"))) if alert_id else (float("-inf"), float("-inf"))
        return min(last + self._delay, first + self._delay * MAX_WAIT_FACTOR)

    def process(self, incident_id: uuid.UUID) -> None:
        """Run one incident to its end or its pause. A failure hands it to a person; nothing escapes."""
        with self._lock:
            alert_id = self._alert_of.pop(incident_id, None)
            self._hits.pop(alert_id, None)  # later hits no longer matter: it is being investigated
        try:
            self.service().run(incident_id)
        except IncidentBusy:
            log.info("investigation %s is already being worked on elsewhere; skipped", incident_id)
        except IncidentGone:
            log.info("investigation %s no longer exists (the data was reset); skipped", incident_id)
        except Exception as exc:
            if self._stop.is_set():
                return
            reason = f"the investigation failed: {type(exc).__name__}: {str(exc)[:300]}"
            log.exception("investigation %s failed", incident_id)
            try:
                self.service().hand_to_human(incident_id, reason)
            except Exception:
                log.exception("investigation %s could not be handed to a person either; it is retried after a restart", incident_id)

    def clear(self) -> None:
        """Drop everything queued and remembered: the demo data was reset, so those alerts are gone."""
        dropped = 0
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
            dropped += 1
        with self._lock:
            self._seen.clear()
            self._hits.clear()
            self._alert_of.clear()
        with self._idle:
            self._pending -= dropped
            self._idle.notify_all()

    def wait_idle(self, timeout: float) -> bool:
        """True once nothing is queued or running (for tests and scripts)."""
        with self._idle:
            return self._idle.wait_for(lambda: self._pending == 0, timeout)

    def stop(self, timeout: float = 5.0) -> None:
        """Stop taking work. A worker in the middle of an LLM call is left to finish in the background."""
        self._stop.set()
        for t in self._threads:
            t.join(timeout)
        self._threads = []


@lru_cache(maxsize=1)
def get_investigation_queue() -> InvestigationQueue:
    from app.services.incident_service import get_incident_service

    s = get_settings()
    return InvestigationQueue(get_incident_service, workers=s.AUTO_INVESTIGATE_WORKERS, delay_seconds=s.AUTO_INVESTIGATE_DELAY_SECONDS)
