"""Audit log on every step: who (agent or analyst), what, when, input summary, result. Fake LLM only."""

import re
from collections import Counter
from pathlib import Path

import pytest
from sqlalchemy import select

from app.agents.bouncer import respond
from app.core.config import Settings
from app.db.investigation_models import AuditLog, ContextRequest
from app.db.session import SessionLocal
from app.llm.provider import LLMUnavailable
from app.schemas.approval import Review
from app.services.audit_service import SUMMARIES, record, record_trail, summarise
from tests.fakes import verdict
from tests.test_investigation_loop import ASK
from tests.test_investigation_queue import new_alert

APP = Path(__file__).resolve().parents[1] / "app"

# What each graph node writes; every run of a node must leave at least one of these.
NODE_EVENTS = {
    "watcher": {"alert_opened"},
    "detective": {"verdict", "invalid_output", "llm_unavailable", "llm_failed", "routed_to_human"},
    "fetch_context": {"context_fetched", "context_invalid", "context_refused"},
    "gate": {"gate_decision"},
    "bouncer": {"action_executed", "action_refused", "no_action"},
    "request_review": {"awaiting_review"},
    "human_review": {"reviewed"},
    "dismiss": {"dismissed"},
}


@pytest.fixture
def saver(db_engine):
    from app.orchestration.checkpointer import close_checkpointer, open_checkpointer

    s = open_checkpointer()
    yield s
    close_checkpointer(s)


def nodes_run(svc, incident) -> Counter:
    """How often each node ran, from the graph's own checkpoint history."""
    history = list(svc._graph.get_state_history(svc._config(incident)))
    scheduled = Counter(n for snap in history for n in snap.next if n != "__start__")  # LangGraph's own entry step
    return scheduled - Counter(svc.snapshot(incident).next)  # what is due now (a pause still waiting) has not run yet


def rows(incident=None) -> list[AuditLog]:
    with SessionLocal() as db:
        q = select(AuditLog).order_by(AuditLog.id)
        return list(db.scalars(q.where(AuditLog.investigation_id == incident) if incident else q))


def assert_every_step_is_on_record(svc, incident) -> None:
    state = svc.snapshot(incident).values
    events = Counter(a["event"] for a in state["audit"])
    for node, times in nodes_run(svc, incident).items():
        assert sum(events[e] for e in NODE_EVENTS[node]) >= times, f"{node} ran {times}x but wrote {dict(events)}"
    trail = [r for r in rows(incident) if r.seq is not None]
    assert [(r.seq, r.actor, r.event) for r in trail] == [(i, a["actor"], a["event"]) for i, a in enumerate(state["audit"])]
    assert all(r.created_at.isoformat() == a["at"] for r, a in zip(trail, state["audit"]))  # when it happened, not when copied
    assert all(r.result or r.input_summary for r in trail)


def service_with(saver, *replies, bouncer=respond, gate=None):
    from app.agents.confidence_gate import decide
    from app.agents.detective import Detective, HealthCheck, detective_node
    from app.agents.watcher import fetch_context, watch
    from app.orchestration.graph import build_graph
    from app.services.incident_service import IncidentService
    from tests.fakes import FakeProvider
    from tests.test_investigation_loop import KNOWN, FakeRetriever

    provider = FakeProvider(*replies)
    graph = build_graph(watcher=watch, detective=detective_node(Detective(provider, KNOWN), FakeRetriever(), HealthCheck(provider)),
                        fetch_context=fetch_context, gate=gate or decide, bouncer=bouncer, checkpointer=saver)
    return IncidentService(SessionLocal, graph)


def test_human_path_approved_and_carried_out(clean_db, saver) -> None:
    svc = service_with(saver, verdict())
    incident = svc.open(new_alert())
    svc.run(incident)
    svc.resume(incident, Review(decision="approve", analyst="asha", comment="seen this before"))
    assert_every_step_is_on_record(svc, incident)
    by_event = {r.event: r for r in rows(incident)}
    assert by_event["alert_opened"].actor == "watcher" and "ws1" in by_event["alert_opened"].input_summary
    assert by_event["verdict"].actor == "detective" and by_event["verdict"].result == "T1003.001, malicious, confidence 0.90 -> gate"
    gate = by_event["gate_decision"]
    assert gate.actor == "gate" and gate.input_summary.startswith("anomaly n/a, mitre 0.67, llm 0.90, history n/a")
    assert "-> human" in gate.result and gate.details["signals"]["mitre"]["value"] == 0.666  # the full breakdown is kept
    assert by_event["awaiting_review"].actor == "orchestrator" and "core evidence is missing" in by_event["awaiting_review"].input_summary
    reviewed = by_event["reviewed"]
    assert (reviewed.actor, reviewed.input_summary, reviewed.result) == ("asha", "approve", "seen this before")  # who: the analyst
    executed = by_event["action_executed"]
    assert executed.actor == "bouncer" and executed.input_summary == "isolate_host ws1 (simulated, by analyst)"
    assert executed.result.startswith("simulated: ws1 is isolated")


def test_auto_path(clean_db, saver) -> None:
    svc = service_with(saver, verdict(), gate=lambda s: {"decision": "auto", "action": {"type": "isolate_host", "target": "ws1", "host": "ws1"},
                                                         "audit": [*s["audit"], {"at": s["audit"][-1]["at"], "actor": "gate", "event": "gate_decision", "details": {"decision": "auto"}}]})
    incident = svc.open(new_alert())
    svc.run(incident)
    assert_every_step_is_on_record(svc, incident)
    assert [r.actor for r in rows(incident)] == ["watcher", "detective", "detective", "gate", "bouncer"]  # no person involved


def test_dismiss_path(clean_db, saver) -> None:
    svc = service_with(saver, verdict(is_malicious=False, suggested_action="none"),
                       gate=lambda s: {"decision": "dismiss", "audit": [*s["audit"], {"at": s["audit"][-1]["at"], "actor": "gate", "event": "gate_decision", "details": {}}]})
    incident = svc.open(new_alert())
    svc.run(incident)
    assert_every_step_is_on_record(svc, incident)
    assert rows(incident)[-1].event == "dismissed"


def test_context_requests_are_audited_and_stored(clean_db, saver) -> None:
    svc = service_with(saver, ASK, ASK, verdict())
    incident = svc.open(new_alert())
    svc.run(incident)
    assert_every_step_is_on_record(svc, incident)
    with SessionLocal() as db:
        requests = list(db.scalars(select(ContextRequest).where(ContextRequest.investigation_id == incident)))
    assert len(requests) == 2 and all(r.requested_by == "detective" and r.query["process"] == "rundll32.exe" for r in requests)
    assert all(r.result_summary for r in requests)


def test_llm_down_and_refused_action(clean_db, saver) -> None:
    svc = service_with(saver, LLMUnavailable("Ollama is not running"))
    incident = svc.open(new_alert())
    svc.run(incident)
    assert_every_step_is_on_record(svc, incident)
    assert any(r.event == "llm_unavailable" and "Ollama is not running" in r.result for r in rows(incident))

    strict = Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", HOST_ALLOWLIST="ws2")
    svc = service_with(saver, verdict(), bouncer=lambda s: respond(s, settings=strict))
    incident = svc.open(new_alert("ws2"))
    svc.run(incident)
    svc.resume(incident, Review(decision="approve", analyst="asha"))
    assert_every_step_is_on_record(svc, incident)
    refused = [r for r in rows(incident) if r.event == "action_refused"]
    assert len(refused) == 1 and refused[0].result == "refused: ws2 is on the host allowlist"
    assert [r.event for r in rows(incident)].count("awaiting_review") == 2  # asked again, with the new reason


def test_copying_again_writes_nothing_twice(clean_db, saver) -> None:
    svc = service_with(saver, verdict())
    incident = svc.open(new_alert())
    svc.run(incident)
    before = len(rows(incident))
    svc.run(incident)  # waiting: syncs again
    svc._sync(incident)
    with SessionLocal() as db:
        assert record_trail(db, incident, svc.snapshot(incident).values["audit"]) == 0
    assert len(rows(incident)) == before


def test_entries_from_outside_a_graph(clean_db, saver) -> None:
    from app.services.investigation_queue import InvestigationQueue

    svc = service_with(saver, verdict())
    q = InvestigationQueue(lambda: svc)
    incident = q.submit(new_alert())
    (queued,) = rows(incident)
    assert (queued.actor, queued.event, queued.seq, queued.result) == ("orchestrator", "queued", None, "investigation opened automatically")
    with SessionLocal() as db:
        record(db, "operator", "containment_released", result="1 IPs, 0 hosts, 0 processes", details={"ips": 1})
        db.commit()
    assert rows()[-1].investigation_id is None and rows()[-1].actor == "operator"


def test_every_event_the_code_writes_has_a_summary() -> None:
    written = set()
    for path in APP.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        written |= set(re.findall(r'_audit\("([a-z_]+)"', text)) | set(re.findall(r'"event": "([a-z_]+)"', text))
        written |= {f"action_{s}" for s in ("executed", "refused")} if 'f"action_{result.status}"' in text else set()
        written |= {"action_planned", "no_action_planned"} if '"action_planned" if action else "no_action_planned"' in text else set()
    assert len(written) >= 20
    assert written - set(SUMMARIES) == set()


def test_summaries_never_lose_an_entry() -> None:
    assert summarise("gate_decision", {"signals": "not a dict"}) == (None, '{"signals": "not a dict"}')
    assert summarise("something_new", {"a": 1}) == (None, '{"a": 1}')
    long = summarise("run_failed", {"reason": "x" * 2000})[1]
    assert len(long) == 500 and long.endswith("…")
