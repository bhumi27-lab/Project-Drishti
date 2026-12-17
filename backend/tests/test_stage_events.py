"""WebSocket events for stage changes: stage_change / approval_needed / incident_closed, with the incident id. Fake LLM only."""

import asyncio
import threading
from typing import Any

import pytest
from pydantic import BaseModel

from app.agents.bouncer import respond
from app.core.config import Settings
from app.schemas.approval import Review
from app.services.event_hub import EventHub
from tests.fakes import verdict
from tests.test_audit import service_with
from tests.test_investigation_loop import ASK
from tests.test_investigation_queue import new_alert


@pytest.fixture
def saver(db_engine):
    from app.orchestration.checkpointer import close_checkpointer, open_checkpointer

    s = open_checkpointer()
    yield s
    close_checkpointer(s)


class RecordingHub(EventHub):
    """Keeps what would have been sent, as the client would receive it."""

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[dict[str, Any]] = []

    def publish(self, event_type: str, data: BaseModel | dict[str, Any]) -> None:
        self.sent.append({"type": event_type, "data": data.model_dump(mode="json") if isinstance(data, BaseModel) else data})


def with_hub(svc, hub):
    svc._hub = hub
    return svc


def moves(hub: RecordingHub) -> list[Any]:
    """stage_change as (from, to); the other messages by type."""
    return [(m["data"]["from"], m["data"]["to"]) if m["type"] == "stage_change" else m["type"] for m in hub.sent]


def assert_well_formed(hub: RecordingHub, incident) -> None:
    for m in hub.sent:
        data = m["data"]
        if m["type"] == "stage_change":
            assert set(data) == {"incident_id", "from", "to", "at", "incident"}
            assert data["incident_id"] == str(incident) and data["incident"]["id"] == str(incident)
            assert data["incident"]["stage"] == data["to"]  # the incident as it is now
        else:
            assert data["id"] == str(incident)


def gate_says(decision: str, **extra):
    def gate(s):
        entry = {"at": s["audit"][-1]["at"], "actor": "gate", "event": "gate_decision", "details": {"decision": decision}}
        return {"decision": decision, **extra, "audit": [*s["audit"], entry]}
    return gate


def test_human_path_pauses_then_closes_after_approval(clean_db, saver) -> None:
    hub = RecordingHub()
    svc = with_hub(service_with(saver, verdict()), hub)
    incident = svc.open(new_alert())
    svc.run(incident)
    assert moves(hub) == [(None, "watcher"), ("watcher", "detective"), ("detective", "gate"), ("gate", "human"), "approval_needed"]
    waiting = hub.sent[-1]["data"]
    assert waiting["stage"] == "human" and waiting["decision"] == "human" and "core evidence is missing" in waiting["reason"]

    hub.sent.clear()
    svc.resume(incident, Review(decision="approve", analyst="asha"))
    assert moves(hub) == [("human", "bouncer"), ("bouncer", "closed"), "incident_closed"]
    closed = hub.sent[-1]["data"]
    assert closed["status"] == "approved" and closed["closed_at"] is not None
    assert_well_formed(hub, incident)


def test_auto_path_never_stops_at_a_person(clean_db, saver) -> None:
    hub = RecordingHub()
    svc = with_hub(service_with(saver, verdict(), gate=gate_says("auto", action={"type": "isolate_host", "target": "ws1", "host": "ws1"})), hub)
    incident = svc.open(new_alert())
    svc.run(incident)
    assert moves(hub) == [(None, "watcher"), ("watcher", "detective"), ("detective", "gate"), ("gate", "bouncer"), ("bouncer", "closed"),
                          "incident_closed"]
    assert hub.sent[-1]["data"]["status"] == "blocked"
    assert_well_formed(hub, incident)


def test_dismiss_path(clean_db, saver) -> None:
    hub = RecordingHub()
    svc = with_hub(service_with(saver, verdict(is_malicious=False, suggested_action="none"), gate=gate_says("dismiss")), hub)
    incident = svc.open(new_alert())
    svc.run(incident)
    assert moves(hub)[-2:] == [("gate", "closed"), "incident_closed"]
    assert hub.sent[-1]["data"]["status"] == "dismissed"


def test_context_requests_go_back_to_the_watcher(clean_db, saver) -> None:
    hub = RecordingHub()
    svc = with_hub(service_with(saver, ASK, ASK, verdict()), hub)
    incident = svc.open(new_alert())
    svc.run(incident)
    assert moves(hub) == [(None, "watcher"), ("watcher", "detective"),
                          ("detective", "watcher"), ("watcher", "detective"),  # context request 1
                          ("detective", "watcher"), ("watcher", "detective"),  # context request 2
                          ("detective", "gate"), ("gate", "human"), "approval_needed"]
    assert_well_formed(hub, incident)


def test_a_refused_action_asks_a_person_again(clean_db, saver) -> None:
    hub = RecordingHub()
    strict = Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", HOST_ALLOWLIST="ws2")
    svc = with_hub(service_with(saver, verdict(), bouncer=lambda s: respond(s, settings=strict)), hub)
    incident = svc.open(new_alert("ws2"))
    svc.run(incident)
    hub.sent.clear()
    svc.resume(incident, Review(decision="approve", analyst="asha"))
    assert moves(hub) == [("human", "bouncer"), ("bouncer", "human"), "approval_needed"]
    assert "allowlist" in hub.sent[-1]["data"]["reason"]


def test_the_llm_being_down_is_announced_as_a_pause_not_an_error(clean_db, saver) -> None:
    from app.llm.provider import LLMUnavailable

    hub = RecordingHub()
    svc = with_hub(service_with(saver, LLMUnavailable("Ollama is not running")), hub)
    incident = svc.open(new_alert())
    svc.run(incident)
    assert moves(hub)[-2:] == [("detective", "human"), "approval_needed"]
    assert "Ollama is not running" in hub.sent[-1]["data"]["reason"]


def test_nothing_is_announced_twice(clean_db, saver) -> None:
    hub = RecordingHub()
    svc = with_hub(service_with(saver, verdict()), hub)
    alert = new_alert()
    incident = svc.open(alert)
    svc.run(incident)
    before = len(hub.sent)
    assert svc.open(alert) == incident  # already open
    svc.run(incident)  # already waiting: syncs again
    svc._sync(incident)
    assert len(hub.sent) == before


def test_automatic_investigations_announce_the_new_incident(clean_db, saver) -> None:
    from app.services.investigation_queue import InvestigationQueue

    hub = RecordingHub()
    svc = with_hub(service_with(saver, verdict()), hub)
    incident = InvestigationQueue(lambda: svc).submit(new_alert())
    assert moves(hub) == [(None, "watcher")]
    assert hub.sent[0]["data"]["incident_id"] == str(incident)


def test_a_broken_hub_never_stops_an_incident(clean_db, saver) -> None:
    class BrokenHub(EventHub):
        def publish(self, event_type, data) -> None:
            raise RuntimeError("socket gone")

    svc = with_hub(service_with(saver, verdict()), BrokenHub())
    incident = svc.open(new_alert())
    assert svc.run(incident).next == ("human_review",)
    svc.resume(incident, Review(decision="approve", analyst="asha"))
    assert svc.get(incident).status == "approved"


def test_the_hub_accepts_messages_from_other_threads() -> None:
    async def run() -> list[int]:
        hub = EventHub()
        queue = hub.subscribe()
        threads = [threading.Thread(target=lambda: [hub.publish("stage_change", {"n": i}) for i in range(50)]) for _ in range(2)]
        for t in threads:
            t.start()
        got = [(await asyncio.wait_for(queue.get(), 5))["data"]["n"] for _ in range(100)]  # the waiting reader is woken
        for t in threads:
            t.join()
        return got

    got = asyncio.run(run())
    assert sorted(got) == sorted([*range(50), *range(50)])
    assert [len(run) for run in _per_thread(got)] == [50, 50]  # each thread's messages arrive in the order it sent them


def _per_thread(got: list[int]) -> list[list[int]]:
    """Split the interleaved 0..49, 0..49 back into two increasing runs (greedy), which only works if each was in order."""
    runs: list[list[int]] = [[], []]
    for n in got:
        target = next((r for r in runs if not r or r[-1] < n), None)
        assert target is not None, f"{n} arrived out of order"
        target.append(n)
    return runs


def test_stage_changes_reach_a_websocket_client(client, hub, saver) -> None:
    """The real socket: the graph runs in this (non-event-loop) thread, the messages still arrive in order."""
    svc = service_with(saver, verdict())
    svc._hub = hub  # the hub the app's /ws/events uses in tests
    with client.websocket_connect("/api/v1/ws/events") as ws:
        incident = svc.open(new_alert())
        svc.run(incident)
        got = [ws.receive_json() for _ in range(5)]
    assert [m["type"] for m in got] == ["stage_change"] * 4 + ["approval_needed"]
    assert [m["data"]["to"] for m in got[:4]] == ["watcher", "detective", "gate", "human"]
    assert all(m["data"]["incident_id"] == str(incident) for m in got[:4]) and got[4]["data"]["id"] == str(incident)
