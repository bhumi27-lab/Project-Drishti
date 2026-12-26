"""Human review through the Approvals API: list what waits, decide, and the paused graph resumes. Fake LLM only."""

import threading
import time
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import select

from app.agents.bouncer import respond
from app.agents.confidence_gate import decide
from app.agents.detective import Detective, HealthCheck, detective_node
from app.agents.watcher import fetch_context, watch
from app.core.config import Settings
from app.db.investigation_models import Action, Approval, BlockedIp, Investigation, IsolatedHost, KilledProcess
from app.db.live_models import Alert, Log
from app.db.session import SessionLocal
from app.main import app
from app.orchestration.checkpointer import close_checkpointer, open_checkpointer
from app.orchestration.graph import build_graph
from app.schemas.approval import Review
from app.services.history_service import host_history
from app.services.incident_service import IncidentBusy, IncidentService, NotAwaitingReview, get_incident_service
from tests.fakes import FakeProvider, verdict
from tests.test_investigation_loop import KNOWN, FakeRetriever
from tests.test_investigation_queue import new_alert

URL = "/api/v1/approvals"


@pytest.fixture
def saver(db_engine):
    s = open_checkpointer()
    yield s
    close_checkpointer(s)


def make_service(saver, *, bouncer=respond, reply=None) -> IncidentService:
    provider = FakeProvider(respond=lambda s, u: reply or verdict())
    graph = build_graph(watcher=watch, detective=detective_node(Detective(provider, KNOWN), FakeRetriever(), HealthCheck(provider)),
                        fetch_context=fetch_context, gate=decide, bouncer=bouncer, checkpointer=saver)
    return IncidentService(SessionLocal, graph)


@pytest.fixture
def svc(saver) -> IncidentService:
    return make_service(saver)


@pytest.fixture
def api(client, svc):
    app.dependency_overrides[get_incident_service] = lambda: svc
    yield client
    app.dependency_overrides.pop(get_incident_service, None)


def waiting(svc: IncidentService, host: str = "ws1") -> uuid.UUID:
    """An incident paused for a person (no anomaly signal on these alerts, so the gate never decides alone)."""
    incident = svc.open(new_alert(host))
    assert svc.run(incident).next == ("human_review",)
    return incident


def rows(model) -> list:
    with SessionLocal() as db:
        return list(db.scalars(select(model)))


def test_pending_lists_only_incidents_waiting_for_a_person(api, svc) -> None:
    first, second = waiting(svc, "ws1"), waiting(svc, "ws2")
    closed = waiting(svc, "ws3")
    svc.resume(closed, Review(decision="reject", analyst="asha"))
    queued = svc.open(new_alert("ws4"))  # not run yet

    items = api.get(URL).json()
    assert [i["id"] for i in items] == [str(first), str(second)]  # longest waiting first
    item = items[0]
    assert (item["stage"], item["status"], item["decision"], item["host"]) == ("human", "open", "human", "ws1")
    assert item["proposed_action"] == {"type": "isolate_host", "target": "ws1", "image": None, "process_id": None}
    assert "core evidence is missing (anomaly)" in item["reason"]
    assert str(closed) not in {i["id"] for i in items} and str(queued) not in {i["id"] for i in items}


def test_approve_resumes_the_graph_and_the_action_is_carried_out(api, svc) -> None:
    incident = waiting(svc)
    res = api.post(f"{URL}/{incident}", json={"decision": "approve", "comment": "credential theft", "analyst": "asha"})
    assert res.status_code == 200, res.text
    out = res.json()
    assert (out["stage"], out["status"], out["decision"], out["reason"]) == ("closed", "approved", "human", None)
    assert out["closed_at"] is not None
    (host,) = rows(IsolatedHost)
    assert host.host == "ws1" and host.investigation_id == incident
    (action,) = rows(Action)
    assert (action.executed_by, action.success) == ("analyst", True)
    (approval,) = rows(Approval)
    assert (approval.analyst, approval.decision, approval.comment, approval.investigation_id) == ("asha", "approve", "credential theft", incident)
    assert api.get(URL).json() == []


@pytest.mark.parametrize(("decision", "status"), [("reject", "rejected"), ("escalate", "escalated")])
def test_reject_and_escalate_close_it_without_an_action(api, svc, decision, status) -> None:
    incident = waiting(svc)
    out = api.post(f"{URL}/{incident}", json={"decision": decision}).json()
    assert (out["stage"], out["status"]) == ("closed", status)
    assert rows(Action) == [] and rows(IsolatedHost) == []
    (approval,) = rows(Approval)
    assert approval.analyst == "analyst" and approval.comment is None  # no login yet: a default name


def test_approve_no_action_confirms_the_verdict_and_touches_nothing(api, svc) -> None:
    incident = waiting(svc)
    res = api.post(f"{URL}/{incident}", json={"decision": "confirm", "comment": "already cleaned up", "analyst": "asha"})
    assert res.status_code == 200, res.text
    out = res.json()
    assert (out["stage"], out["status"], out["decision"], out["reason"]) == ("closed", "approved", "human", None)
    assert rows(Action) == [] and rows(IsolatedHost) == [] and rows(BlockedIp) == [] and rows(KilledProcess) == []
    (approval,) = rows(Approval)
    assert (approval.analyst, approval.decision, approval.comment) == ("asha", "confirm", "already cleaned up")
    d = api.get(f"/api/v1/incidents/{incident}").json()
    (entry,) = [a for a in d["audit"] if a["event"] == "reviewed"]
    assert (entry["actor"], entry["input_summary"], entry["result"]) == (
        "asha", "approve, no action", "verdict confirmed, no action taken: already cleaned up")
    assert not [a for a in d["audit"] if a["actor"] == "bouncer"]
    assert api.get(URL).json() == []
    assert api.post(f"{URL}/{incident}", json={"decision": "approve"}).status_code == 409  # decided is decided
    assert host_history_of("ws1") == (1, 0)  # counts as confirmed, not as cleared


def host_history_of(host: str) -> tuple[int, int]:
    with SessionLocal() as db:
        h = host_history(db, host)
    return h.confirmed, h.cleared


def test_an_alert_shows_awaiting_approval_while_a_person_has_to_decide(api, svc) -> None:
    incident = waiting(svc)

    def statuses(query: str = "") -> list[str]:
        return [a["status"] for a in api.get(f"/api/v1/alerts{query}").json()]

    assert statuses() == ["awaiting_approval"]
    assert statuses("?status=awaiting_approval") == ["awaiting_approval"]
    assert statuses("?status=investigating") == []
    detail = api.get(f"/api/v1/incidents/{incident}").json()
    assert detail["alert"]["status"] == "awaiting_approval"
    assert api.get(f"/api/v1/alerts/{detail['alert']['id']}").json()["status"] == "awaiting_approval"
    api.post(f"{URL}/{incident}", json={"decision": "confirm"})
    assert statuses() == ["closed"] and statuses("?status=awaiting_approval") == []


def test_a_process_to_kill_is_shown_with_its_image_and_pid(saver, client) -> None:
    svc = make_service(saver, reply=verdict(suggested_action="kill_process"))
    incident = svc.open(new_alert("ws1"))
    with SessionLocal() as db:
        event = Log(host="ws1", timestamp=datetime.now(UTC), event_id=1, process=r"C:\x\evil.exe", raw="x",
                    parsed={"ProcessGuid": "{11111111-2222-3333-4444-555555555555}", "ProcessId": "4312"})
        db.add(event)
        db.flush()
        db.get(Alert, db.get(Investigation, incident).alert_id).event_ids = [str(event.id)]
        db.commit()
    svc.run(incident)
    (item,) = client.get(URL).json()
    assert item["proposed_action"] == {"type": "kill_process", "target": "ws1 {11111111-2222-3333-4444-555555555555}",
                                       "image": r"C:\x\evil.exe", "process_id": "4312"}


def test_a_refused_approval_comes_back_with_the_reason(client, saver) -> None:
    strict = Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", HOST_ALLOWLIST="ws1")
    svc = make_service(saver, bouncer=lambda s: respond(s, settings=strict))
    app.dependency_overrides[get_incident_service] = lambda: svc
    try:
        incident = waiting(svc)
        out = client.post(f"{URL}/{incident}", json={"decision": "approve"}).json()
        assert (out["stage"], out["status"]) == ("human", "open")
        assert out["reason"].startswith("the Bouncer refused the action: ws1 is on the host allowlist")
        assert [i["id"] for i in client.get(URL).json()] == [str(incident)]  # waiting again
        assert client.post(f"{URL}/{incident}", json={"decision": "reject"}).json()["status"] == "rejected"
        assert [a.decision for a in sorted(rows(Approval), key=lambda a: a.created_at)] == ["approve", "reject"]
    finally:
        app.dependency_overrides.pop(get_incident_service, None)


def test_a_decided_incident_cannot_be_decided_again(api, svc) -> None:
    incident = waiting(svc)
    assert api.post(f"{URL}/{incident}", json={"decision": "reject"}).status_code == 200
    again = api.post(f"{URL}/{incident}", json={"decision": "approve"})
    assert again.status_code == 409 and "not waiting" in again.json()["detail"]
    assert rows(Action) == [] and len(rows(Approval)) == 1


def test_errors(api, svc) -> None:
    assert api.post(f"{URL}/{uuid.uuid4()}", json={"decision": "approve"}).status_code == 404
    assert api.post(f"{URL}/not-a-uuid", json={"decision": "approve"}).status_code == 422
    incident = waiting(svc)
    for body in ({}, {"decision": "maybe"}, {"decision": "approve", "analyst": ""}, {"decision": "approve", "comment": "x" * 2001}):
        assert api.post(f"{URL}/{incident}", json=body).status_code == 422, body
    running = svc.open(new_alert("ws9"))  # queued, not paused
    assert api.post(f"{URL}/{running}", json={"decision": "approve"}).status_code == 409


def test_two_analysts_at_the_same_moment_one_wins(saver) -> None:
    def slow_bouncer(state):
        time.sleep(0.5)  # keep the first decision busy while the second arrives
        return respond(state)

    svc = make_service(saver, bouncer=slow_bouncer)
    incident = waiting(svc)
    outcomes: list[str] = []

    def decide_as(name: str) -> None:
        try:
            svc.resume(incident, Review(decision="approve", analyst=name))
            outcomes.append("done")
        except (IncidentBusy, NotAwaitingReview) as exc:
            outcomes.append(type(exc).__name__)

    threads = [threading.Thread(target=decide_as, args=(n,)) for n in ("asha", "ravi")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(outcomes) == ["IncidentBusy", "done"]
    assert len(rows(Action)) == len(rows(Approval)) == len(rows(IsolatedHost)) == 1


def test_a_busy_incident_is_a_409(api, svc, monkeypatch) -> None:
    incident = waiting(svc)

    def busy(*_a, **_k):
        raise IncidentBusy("x")

    monkeypatch.setattr(svc, "resume", busy)
    res = api.post(f"{URL}/{incident}", json={"decision": "approve"})
    assert res.status_code == 409 and "right now" in res.json()["detail"]


def test_a_worker_does_not_run_an_incident_someone_is_deciding(saver) -> None:
    svc = make_service(saver)
    incident = waiting(svc)
    with svc._exclusive(incident):
        with pytest.raises(IncidentBusy):
            svc.run(incident)
    with SessionLocal() as db:
        assert db.get(Investigation, incident).stage == "human"


def _until(ws, last: str, limit: int = 12) -> list[dict]:
    got: list[dict] = []
    while not got or got[-1]["type"] != last:
        assert len(got) < limit, got
        got.append(ws.receive_json())
    return got


def test_what_the_dashboard_does_approve_over_http_with_the_socket_open(api, svc, hub) -> None:
    """Phase 7 item 4: the UI's path. POST resumes the graph; the socket tells every open page; the detail shows the trail."""
    svc._hub = hub  # the hub /ws/events uses in tests
    incident = waiting(svc)
    assert [i["id"] for i in api.get(URL).json()] == [str(incident)]
    with api.websocket_connect("/api/v1/ws/events") as ws:
        out = api.post(f"{URL}/{incident}", json={"decision": "approve"}).json()
        got = _until(ws, "incident_closed")
    assert (out["stage"], out["status"]) == ("closed", "approved")
    assert [(m["data"]["from"], m["data"]["to"]) for m in got if m["type"] == "stage_change"] == [("human", "bouncer"), ("bouncer", "closed")]
    assert got[-1]["data"]["id"] == str(incident) and got[-1]["data"]["status"] == "approved"
    assert api.get(URL).json() == []
    d = api.get(f"/api/v1/incidents/{incident}").json()
    assert [(a["decision"], a["analyst"]) for a in d["approvals"]] == [("approve", "analyst")]
    assert [(a["type"], a["target"], a["executed_by"], a["success"]) for a in d["actions"]] == [("isolate_host", "ws1", "analyst", True)]
    assert "reviewed" in [a["event"] for a in d["audit"]]


def test_what_the_dashboard_does_when_the_bouncer_refuses(client, saver, hub) -> None:
    strict = Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", HOST_ALLOWLIST="ws1")
    svc = make_service(saver, bouncer=lambda s: respond(s, settings=strict))
    svc._hub = hub
    app.dependency_overrides[get_incident_service] = lambda: svc
    try:
        incident = waiting(svc)
        with client.websocket_connect("/api/v1/ws/events") as ws:
            out = client.post(f"{URL}/{incident}", json={"decision": "approve"}).json()
            got = _until(ws, "approval_needed")
        assert (out["stage"], out["status"]) == ("human", "open") and "allowlist" in out["reason"]
        assert [m["data"]["to"] for m in got if m["type"] == "stage_change"][-1] == "human"
        assert got[-1]["data"]["reason"] == out["reason"]  # every open page sees why it is back
        (action,) = client.get(f"/api/v1/incidents/{incident}").json()["actions"]
        assert action["success"] is False
    finally:
        app.dependency_overrides.pop(get_incident_service, None)
