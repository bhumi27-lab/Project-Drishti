"""The full graph (7.3) on PostgreSQL: every route, the human pause, and carrying on after a restart."""

import json
import subprocess
import sys
import uuid
from functools import partial
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.agents.bouncer import respond
from app.agents.confidence_gate import after_gate
from app.agents.detective import Detective, detective_node
from app.agents.human_review import after_human
from app.agents.watcher import correlation_key, fetch_context, watch
from app.core.config import Settings
from app.db.investigation_models import Action, Investigation, IsolatedHost
from app.db.live_models import Alert
from app.db.session import SessionLocal
from app.ingest.normalize import normalize_file
from app.llm.provider import LLMUnavailable
from app.orchestration.checkpointer import close_checkpointer, open_checkpointer
from app.orchestration.graph import build_graph, default_graph
from app.schemas.approval import Review
from app.schemas.gate import GateBreakdown
from app.services.event_pipeline import REPLAY_DIR
from app.services.incident_service import IncidentService, NotAwaitingReview
from app.services.log_service import save_event
from tests.fakes import FakeProvider, verdict
from tests.test_investigation_loop import ASK, KNOWN, FakeRetriever

BACKEND = Path(__file__).resolve().parents[1]
ACTION = {"type": "isolate_host", "target": "some-host", "host": "some-host"}
APPROVE = Review(decision="approve", analyst="asha", comment="looks real")


@pytest.fixture
def alert_id(clean_db, watcher) -> uuid.UUID:
    """The T1003.001 slice stored, with the alert the Watcher raises for it."""
    found = None
    with SessionLocal() as db:
        for event in normalize_file(REPLAY_DIR / "attacks/T1003.001.xml"):
            save_event(db, event)
            mine = [d for d in watcher.detect(event) if correlation_key(d) == "T1003"]
            if mine:
                found = watcher._record(event, "T1003", mine)
    assert found is not None
    return found.id


@pytest.fixture
def saver(db_engine):
    s = open_checkpointer()
    yield s
    close_checkpointer(s)


class Bouncer:
    """Counts what reaches it; executes nothing."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def __call__(self, state) -> dict:
        self.seen.append(state["incident_id"])
        return {"action": {**state["action"], "result": {"status": "executed"}}}


def service(saver, *replies, decision="human", bouncer=None, gate=None):
    provider = FakeProvider(*replies)
    graph = build_graph(
        watcher=watch,
        detective=detective_node(Detective(provider, KNOWN), FakeRetriever()),
        fetch_context=fetch_context,
        gate=gate or (lambda s: {"decision": decision, "confidence": 0.7, "confidence_breakdown": {"total": 0.7}, "action": ACTION}),
        bouncer=bouncer or Bouncer(),
        checkpointer=saver,
    )
    return IncidentService(SessionLocal, graph), provider


def row(incident_id) -> Investigation:
    with SessionLocal() as db:
        return db.get_one(Investigation, incident_id)


def alert_status(alert_id) -> str:
    with SessionLocal() as db:
        return db.get_one(Alert, alert_id).status


def test_auto_goes_straight_to_the_bouncer(alert_id, saver) -> None:
    bouncer = Bouncer()
    svc, _ = service(saver, verdict(), decision="auto", bouncer=bouncer)
    incident = svc.open(alert_id)
    assert row(incident).stage == "watcher" and alert_status(alert_id) == "investigating"
    svc.run(incident)
    rec = row(incident)
    assert bouncer.seen == [str(incident)]
    assert (rec.stage, rec.status, rec.decision) == ("closed", "blocked", "auto") and rec.closed_at is not None
    assert rec.technique_id == "T1003.001" and rec.confidence == 0.7 and rec.proposed_action == {**ACTION, "result": {"status": "executed"}}
    assert alert_status(alert_id) == "closed"


def test_dismiss_closes_without_an_action_but_is_on_the_record(alert_id, saver) -> None:
    bouncer = Bouncer()
    svc, _ = service(saver, verdict(is_malicious=False, suggested_action="none"), decision="dismiss", bouncer=bouncer)
    incident = svc.open(alert_id)
    svc.run(incident)
    rec = row(incident)
    assert bouncer.seen == [] and (rec.stage, rec.status, rec.decision) == ("closed", "dismissed", "dismiss")
    assert rec.state["audit"][-1]["event"] == "dismissed" and rec.state["action"] is None


def test_the_watcher_node_loads_the_evidence(alert_id, saver) -> None:
    svc, provider = service(saver, verdict())
    incident = svc.open(alert_id)
    state = svc.run(incident).values
    assert state["alert"]["id"] == str(alert_id) and state["sigma_hint"]["techniques"] == ["T1003.001"]
    assert len(state["events"]) == state["alert"]["hit_count"] and "raw" not in state["events"][0]
    assert [e["timestamp"] for e in state["events"]] == sorted(e["timestamp"] for e in state["events"])
    assert state["related_events"] and all(r["kind"] == "process_chain" for r in state["related_events"])
    assert "process_chain" in provider.calls[0]["user"]  # the Detective sees the parents on its first look
    assert state["audit"][0]["event"] == "alert_opened"


@pytest.mark.parametrize(("decision", "status", "acts"), [("approve", "approved", True), ("reject", "rejected", False), ("escalate", "escalated", False)])
def test_human_pause_and_each_answer(alert_id, saver, decision, status, acts) -> None:
    bouncer = Bouncer()
    svc, provider = service(saver, verdict(), bouncer=bouncer)
    incident = svc.open(alert_id)
    snap = svc.run(incident)
    rec = row(incident)
    assert snap.next == ("human_review",) and (rec.stage, rec.status, rec.decision) == ("human", "open", "human")
    assert rec.closed_at is None and bouncer.seen == []
    assert snap.interrupts[0].value["proposed_action"] == ACTION

    svc.resume(incident, Review(decision=decision, analyst="asha", comment=None))
    rec = row(incident)
    assert (rec.stage, rec.status, rec.decision) == ("closed", status, "human")
    assert bouncer.seen == ([str(incident)] if acts else [])
    assert len(provider.calls) == 1  # resuming does not investigate again
    (entry,) = [a for a in rec.state["audit"] if a["event"] == "reviewed"]
    assert entry["actor"] == "asha" and entry["details"]["decision"] == decision


def test_the_context_loop_still_works_inside_the_full_graph(alert_id, saver) -> None:
    svc, provider = service(saver, ASK, ASK, ASK)
    state = svc.run(svc.open(alert_id)).values
    assert len(provider.calls) == 3 and state["context_requests"] == 2


def test_no_usable_verdict_skips_the_gate_and_waits_for_a_person(alert_id, saver) -> None:
    def gate(_state):
        raise AssertionError("nothing to score")

    svc, _ = service(saver, LLMUnavailable("Ollama is not running"), gate=gate)
    incident = svc.open(alert_id)
    assert svc.run(incident).next == ("human_review",)
    rec = row(incident)
    assert (rec.stage, rec.decision, rec.confidence) == ("human", "human", None)


def test_one_incident_per_alert_and_running_again_changes_nothing(alert_id, saver) -> None:
    svc, provider = service(saver, verdict())
    incident = svc.open(alert_id)
    assert svc.open(alert_id) == incident
    svc.run(incident)
    svc.run(incident)  # waiting: not restarted
    assert len(provider.calls) == 1 and row(incident).stage == "human"
    svc.resume(incident, Review(decision="reject", analyst="asha"))
    svc.run(incident)  # finished: not restarted
    with pytest.raises(NotAwaitingReview):
        svc.resume(incident, APPROVE)
    assert row(incident).status == "rejected" and len(provider.calls) == 1
    with SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(Investigation)) == 1
    with pytest.raises(LookupError):
        svc.open(uuid.uuid4())


_OTHER_PROCESS = """
import json, sys, uuid
from app.db.session import SessionLocal
from app.orchestration.checkpointer import open_checkpointer, close_checkpointer
from app.schemas.approval import Review
from app.services.incident_service import IncidentService
from tests.test_incident_graph import Bouncer, service
saver = open_checkpointer()
bouncer = Bouncer()
svc, provider = service(saver, bouncer=bouncer)  # no scripted replies: any LLM call would fail
incident = uuid.UUID(sys.argv[1])
before = svc.snapshot(incident)
svc.resume(incident, Review(decision="approve", analyst="asha"))
after = svc.snapshot(incident).values
print(json.dumps({"next": before.next, "events": len(before.values["events"]), "bouncer": bouncer.seen,
                  "llm_calls": len(provider.calls), "review": after["review"]["decision"]}))
close_checkpointer(saver)
"""


def test_a_paused_incident_survives_a_restart(alert_id) -> None:
    """Paused here, resumed by a separate Python process that shares nothing but PostgreSQL."""
    first = open_checkpointer()
    svc, _ = service(first, verdict())
    incident = svc.open(alert_id)
    events = len(svc.run(incident).values["events"])
    close_checkpointer(first)

    done = subprocess.run([sys.executable, "-c", _OTHER_PROCESS, str(incident)], cwd=BACKEND, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    assert seen == {"next": ["human_review"], "events": events, "bouncer": [str(incident)], "llm_calls": 0, "review": "approve"}
    assert (row(incident).stage, row(incident).status) == ("closed", "approved")


def test_an_incident_cut_off_mid_run_carries_on_where_it_stopped(alert_id, saver) -> None:
    def crash(_state):
        raise RuntimeError("power cut")

    svc, provider = service(saver, verdict(), gate=crash)
    incident = svc.open(alert_id)
    with pytest.raises(RuntimeError):
        svc.run(incident)
    assert len(provider.calls) == 1 and row(incident).status == "open"

    again, second_provider = service(saver, decision="auto")  # no replies: the Detective must not be asked again
    again.run(incident)
    assert second_provider.calls == [] and row(incident).status == "blocked"


def test_nul_characters_from_the_model_do_not_break_the_row(alert_id, saver) -> None:
    svc, _ = service(saver, verdict(reasoning="dump\x00ed lsass"))
    incident = svc.open(alert_id)
    svc.run(incident)
    assert row(incident).state["llm_verdict"]["reasoning"] == "dumped lsass"


def test_the_real_gate_scores_and_its_breakdown_is_stored(alert_id, saver, monkeypatch) -> None:
    import app.orchestration.graph as graph_module

    node = detective_node(Detective(FakeProvider(verdict(confidence=0.9)), KNOWN), FakeRetriever())
    monkeypatch.setattr(graph_module, "_default_detective", lambda: node)
    svc = IncidentService(SessionLocal, default_graph(saver, SessionLocal))
    incident = svc.open(alert_id)
    svc.run(incident)
    rec = row(incident)
    b = GateBreakdown.model_validate(rec.confidence_breakdown)
    assert rec.confidence == b.confidence == rec.state["confidence"] and rec.decision == b.decision == "human"
    assert b.signals["mitre"].value == 0.666 and b.signals["llm"].value == 0.9 and b.signals["history"].value is None
    assert rec.proposed_action["type"] == "isolate_host" and rec.proposed_action["target"] == rec.state["alert"]["host"]
    (entry,) = [a for a in rec.state["audit"] if a["event"] == "gate_decision"]
    assert entry["actor"] == "gate" and entry["details"] == rec.confidence_breakdown


def test_an_automatic_incident_without_an_action_goes_to_a_person_once(alert_id, saver) -> None:
    svc, _ = service(saver, verdict(), gate=lambda s: {"decision": "auto", "action": None}, bouncer=respond)
    incident = svc.open(alert_id)
    svc.run(incident)
    rec = row(incident)
    assert (rec.stage, rec.status, rec.decision) == ("human", "open", "human")  # never reported as "blocked"
    svc.resume(incident, APPROVE)
    assert (row(incident).stage, row(incident).status) == ("closed", "approved")


def test_an_allowlisted_target_always_ends_with_a_person(alert_id, saver) -> None:
    strict = Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", HOST_ALLOWLIST="some-host")
    svc, _ = service(saver, verdict(), decision="auto", bouncer=partial(respond, settings=strict))
    incident = svc.open(alert_id)
    svc.run(incident)
    assert (row(incident).stage, row(incident).decision) == ("human", "human")
    svc.resume(incident, APPROVE)  # an approval does not override the allowlist
    rec = row(incident)
    assert (rec.stage, rec.status) == ("human", "open") and "allowlist" in rec.proposed_action["result"]["detail"]
    svc.resume(incident, Review(decision="reject", analyst="asha"))
    assert row(incident).status == "rejected"
    with SessionLocal() as db:
        assert [(a.executed_by, a.success) for a in db.scalars(select(Action).order_by(Action.created_at))] == [("bouncer", False), ("analyst", False)]
        assert db.scalar(select(func.count()).select_from(IsolatedHost)) == 0


def test_an_approved_action_is_carried_out(alert_id, saver) -> None:
    svc, _ = service(saver, verdict(), bouncer=respond)
    incident = svc.open(alert_id)
    svc.run(incident)
    svc.resume(incident, APPROVE)
    assert (row(incident).stage, row(incident).status) == ("closed", "approved")
    with SessionLocal() as db:
        (host,) = db.scalars(select(IsolatedHost))
        assert host.host == "some-host" and host.investigation_id == incident
        assert db.scalars(select(Action)).one().executed_by == "analyst"


def test_routing_fails_towards_a_person() -> None:
    assert after_gate({"decision": "auto"}) == "bouncer" and after_gate({"decision": "dismiss"}) == "dismiss"
    assert after_gate({"decision": "human"}) == after_gate({"decision": "??"}) == after_gate({}) == "human_review"
    assert after_human({"review": {"decision": "approve"}}) == "bouncer"
    assert after_human({"review": {"decision": "reject"}}) == after_human({"review": None}) == after_human({}) == "end"
