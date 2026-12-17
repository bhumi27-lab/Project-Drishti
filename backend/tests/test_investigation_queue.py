"""Automatic investigations: one per alert, delayed, a few at a time, durable, and safe when the LLM is down. Fake LLM only."""

import asyncio
import threading
import time
import uuid
from datetime import UTC, datetime
from functools import partial

import pytest
from sqlalchemy import func, select

from app.agents.bouncer import respond
from app.agents.confidence_gate import decide
from app.agents.detective import Detective, HealthCheck, detective_node
from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest, fetch_context, watch
from app.db.investigation_models import Investigation
from app.db.live_models import Alert
from app.db.session import SessionLocal
from app.orchestration.checkpointer import close_checkpointer, open_checkpointer
from app.orchestration.graph import build_graph
from app.services.event_pipeline import REPLAY_DIR
from app.services.incident_service import IncidentService
from app.services.investigation_queue import InvestigationQueue
from app.services.replay_service import ReplayService
from tests.fakes import FakeProvider, verdict
from tests.test_investigation_loop import KNOWN, FakeRetriever


@pytest.fixture
def saver(db_engine):
    s = open_checkpointer()
    yield s
    close_checkpointer(s)


def make_queue(saver, provider, *, workers=1, delay=0.0, gate=None) -> InvestigationQueue:
    graph = build_graph(
        watcher=watch,
        detective=detective_node(Detective(provider, KNOWN), FakeRetriever(), HealthCheck(provider)),
        fetch_context=fetch_context,
        gate=gate or decide,
        bouncer=respond,
        checkpointer=saver,
    )
    return InvestigationQueue(lambda: IncidentService(SessionLocal, graph), workers=workers, delay_seconds=delay)


def replay(scenario: str, hub, sigma_rules, q: InvestigationQueue) -> None:
    """Play a slice through a Watcher wired to the queue, as the app does."""
    watcher = WatcherLite(SessionLocal, hub, sigma_rules, fallback_techniques_from_manifest(REPLAY_DIR), on_alert=q.on_alert)
    service = ReplayService(SessionLocal, hub, on_event=watcher.handle)

    async def play() -> None:
        run = service.start_scenario(scenario, speed=100_000, min_duration=0)
        await run.task

    asyncio.run(play())


def investigations() -> list[Investigation]:
    with SessionLocal() as db:
        return list(db.scalars(select(Investigation).order_by(Investigation.created_at)))


def new_alert(host: str = "ws1") -> uuid.UUID:
    now = datetime.now(UTC)
    with SessionLocal() as db:
        alert = Alert(host=host, correlation_key="T1003", rule_title="Lsass Memory Dump", severity="high", detection="sigma",
                      first_seen=now, last_seen=now, technique_id="T1003.001", mitre_hints=["T1003.001"])
        db.add(alert)
        db.commit()
        return alert.id


def test_one_investigation_per_alert_never_per_event(clean_db, saver, hub, sigma_rules) -> None:
    provider = FakeProvider(respond=lambda s, u: verdict())
    q = make_queue(saver, provider, delay=0.5)
    replay("T1003.001", hub, sigma_rules, q)  # 7 matching events, one correlated alert; queued, workers not started yet
    q.start()
    try:
        assert q.wait_idle(60)
    finally:
        q.stop()
    with SessionLocal() as db:
        alerts = list(db.scalars(select(Alert)))
    (alert,) = alerts
    (inc,) = investigations()
    assert alert.hit_count == 7 and inc.alert_id == alert.id and len(provider.calls) == 1
    assert len(inc.state["events"]) == 7  # every hit made before it ran is in the evidence
    assert inc.stage == "human" and inc.state["confidence_breakdown"]["profile"] == "sigma_precise"


def test_it_waits_for_the_alert_to_go_quiet_but_not_for_ever(clean_db, saver) -> None:
    now = [0.0]
    q = InvestigationQueue(lambda: None, delay_seconds=10, clock=lambda: now[0])  # type: ignore[arg-type, return-value]
    alert, incident = uuid.uuid4(), uuid.uuid4()
    q._hits[alert], q._alert_of[incident] = (0.0, 0.0), alert
    assert q._ready_at(incident) == 10
    q._hits[alert] = (0.0, 8.0)  # another hit at 8 s
    assert q._ready_at(incident) == 18
    q._hits[alert] = (0.0, 49.0)  # still going at 49 s: the cap (5 x 10 s) wins
    assert q._ready_at(incident) == 50
    assert q._ready_at(uuid.uuid4()) == float("-inf")  # recovered after a restart: no waiting


def test_an_alert_updated_after_its_investigation_does_not_get_a_second(clean_db, saver) -> None:
    alert = new_alert()
    first = make_queue(saver, FakeProvider(respond=lambda s, u: verdict()))
    assert first.submit(alert) is not None and first.submit(alert) is None
    restarted = make_queue(saver, FakeProvider())  # a new process knows nothing in memory: the database says no
    assert restarted.submit(alert) is None
    assert len(investigations()) == 1


def test_queued_and_interrupted_investigations_continue_after_a_restart(clean_db, saver) -> None:
    alert = new_alert()
    before = make_queue(saver, FakeProvider(), delay=3600)
    incident = before.submit(alert)  # queued, then the process "stops" before its turn
    assert investigations()[0].stage == "watcher"

    provider = FakeProvider(respond=lambda s, u: verdict())
    after = make_queue(saver, provider, delay=3600)
    after.start()
    try:
        assert wait_for(lambda: investigations()[0].stage == "human")  # no new delay for old work
    finally:
        after.stop()
    assert investigations()[0].id == incident and len(provider.calls) == 1


def wait_for(predicate, timeout: float = 30.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return False


class Tracker:
    """A fake LLM that records how many investigations ask it at the same time."""

    def __init__(self, barrier: threading.Barrier | None = None) -> None:
        self.now = self.most = 0
        self.lock = threading.Lock()
        self.barrier = barrier

    def __call__(self, system: str, user: str) -> dict:
        with self.lock:
            self.now += 1
            self.most = max(self.most, self.now)
        try:
            if self.barrier:
                self.barrier.wait(timeout=10)
            time.sleep(0.15)
            return verdict()
        finally:
            with self.lock:
                self.now -= 1


def test_one_at_a_time_by_default(clean_db, saver) -> None:
    tracker = Tracker()
    q = make_queue(saver, FakeProvider(respond=tracker))
    for _ in range(4):
        q.submit(new_alert())
    q.start()
    try:
        assert q.wait_idle(60)
    finally:
        q.stop()
    assert tracker.most == 1 and [i.stage for i in investigations()] == ["human"] * 4


def test_more_workers_run_side_by_side(clean_db, saver) -> None:
    tracker = Tracker(threading.Barrier(2))  # only passes when two investigations ask together
    q = make_queue(saver, FakeProvider(respond=tracker), workers=2)
    for _ in range(2):
        q.submit(new_alert())
    q.start()
    try:
        assert q.wait_idle(60)
    finally:
        q.stop()
    assert tracker.most == 2


def test_a_provider_that_fails_its_health_check_sends_the_incident_to_a_person(clean_db, saver) -> None:
    provider = FakeProvider(healthy=False, health_detail="Ollama is not running at http://localhost:11434")
    q = make_queue(saver, provider)
    q.submit(new_alert())
    q.start()
    try:
        assert q.wait_idle(30)
    finally:
        q.stop()
    (inc,) = investigations()
    assert provider.calls == [] and (inc.stage, inc.status, inc.decision) == ("human", "open", "human")
    assert inc.state["llm_verdict"]["reason"] == "LLM health check failed: Ollama is not running at http://localhost:11434"
    assert any(a["event"] == "llm_unavailable" for a in inc.state["audit"])


def test_a_run_that_crashes_ends_with_a_person_and_no_action(clean_db, saver) -> None:
    def broken_gate(_state):
        raise RuntimeError("the gate fell over")

    q = make_queue(saver, FakeProvider(respond=lambda s, u: verdict()), gate=broken_gate)
    q.submit(new_alert())
    q.start()
    try:
        assert q.wait_idle(30)
    finally:
        q.stop()
    (inc,) = investigations()
    assert (inc.stage, inc.status) == ("human", "open") and inc.state["action"] is None
    assert "the gate fell over" in inc.state["llm_verdict"]["reason"]
    assert [a["event"] for a in inc.state["audit"]][-2:] == ["run_failed", "awaiting_review"]


def test_the_health_check_is_reused_while_healthy_and_retried_when_not() -> None:
    now = [0.0]
    provider = FakeProvider()
    check = HealthCheck(provider, ttl=30, clock=lambda: now[0])
    assert check()[0] and check()[0] and provider.health_checks == 1
    now[0] = 31
    check()
    assert provider.health_checks == 2
    provider.healthy = False
    now[0] = 100
    assert not check()[0] and not check()[0] and provider.health_checks == 4

    class Exploding(FakeProvider):
        def health(self):
            raise ConnectionError("boom")

    assert HealthCheck(Exploding())() == (False, "ConnectionError: boom")


def test_auto_investigate_is_a_switch(monkeypatch) -> None:
    import app.core.config as config
    from app.services.event_pipeline import get_event_pipeline
    from app.services.investigation_queue import get_investigation_queue

    def watcher_hook():
        get_event_pipeline.cache_clear()
        try:
            return get_event_pipeline()._on_event.__self__._on_alert  # the Watcher behind the pipeline
        finally:
            get_event_pipeline.cache_clear()

    assert config.get_settings().AUTO_INVESTIGATE is False  # tests turn it off (conftest)
    assert watcher_hook() is None
    on = config.Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", AUTO_INVESTIGATE=True)
    monkeypatch.setattr(config, "get_settings", lambda: on)
    hook = watcher_hook()
    assert hook is not None and hook.__self__ is get_investigation_queue()
    get_investigation_queue.cache_clear()


def test_the_app_does_not_start_the_queue_when_switched_off(api_client) -> None:
    assert not any(t.name.startswith("investigation-worker") for t in threading.enumerate())
