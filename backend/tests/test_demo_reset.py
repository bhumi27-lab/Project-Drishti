"""Reset demo data: the route, the service and the script. Fake LLM only, against the test database."""

import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import func, select, text

from app.core.config import Settings
from app.db.investigation_models import Action, Approval, AuditLog, BlockedIp, ContextRequest, Investigation, IsolatedHost, KilledProcess
from app.db.live_models import Alert, Log
from app.db.session import SessionLocal
from app.main import app
from app.schemas.approval import Review
from app.services import runtime_settings
from app.services.incident_service import IncidentGone, get_incident_service
from tests.fakes import FakeProvider, verdict
from tests.test_approvals_api import make_service, saver, waiting  # noqa: F401  (saver is a fixture)
from tests.test_investigation_queue import make_queue, new_alert

URL = "/api/v1/demo/reset"
EMPTIED = (Log, Alert, Investigation, ContextRequest, Action, Approval, BlockedIp, IsolatedHost, KilledProcess)


@pytest.fixture
def svc(saver):  # noqa: F811
    return make_service(saver)


@pytest.fixture
def api(client, svc):
    app.dependency_overrides[get_incident_service] = lambda: svc
    yield client
    app.dependency_overrides.pop(get_incident_service, None)


def count(model) -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(model))


def checkpoints() -> int:
    with SessionLocal() as db:
        return db.scalar(text("SELECT count(*) FROM checkpoints"))


def resets() -> list[AuditLog]:
    with SessionLocal() as db:
        return list(db.scalars(select(AuditLog).where(AuditLog.event == "demo_data_reset").order_by(AuditLog.id)))


def filled(svc) -> None:
    """One incident carried out, one still waiting for a person."""
    done = waiting(svc, "ws1")
    svc.resume(done, Review(decision="approve", analyst="asha"))
    waiting(svc, "ws2")


def test_reset_empties_the_pipeline_tables_and_keeps_the_audit_log(api, svc) -> None:
    filled(svc)
    assert checkpoints() > 0
    before_audit, before_reset = count(AuditLog), len(resets())

    res = api.post(URL, json={"confirm": True})
    assert res.status_code == 200, res.text
    assert res.json() == {"logs": 0, "alerts": 2, "investigations": 2, "actions": 1, "approvals": 1, "containment": 1}
    assert [count(m) for m in EMPTIED] == [0] * len(EMPTIED)
    assert checkpoints() == 0
    assert count(AuditLog) == before_audit + 1  # nothing removed, one entry about the reset
    (entry,) = resets()[before_reset:]
    assert (entry.actor, entry.input_summary, entry.details["alerts"]) == ("operator", "reset from Settings", 2)
    assert api.get("/api/v1/incidents").json() == []


def test_reset_can_be_repeated_and_the_pipeline_works_afterwards(api, svc) -> None:
    filled(svc)
    assert api.post(URL, json={"confirm": True}).status_code == 200
    again = api.post(URL, json={"confirm": True}).json()
    assert set(again.values()) == {0}
    waiting(svc, "ws1")
    assert count(Investigation) == 1


def test_reset_needs_an_explicit_confirmation(api, svc) -> None:
    waiting(svc)
    for body in ({}, {"confirm": False}, {"confirm": "yes please"}):
        assert api.post(URL, json=body).status_code == 422, body
    assert count(Investigation) == 1


def test_reset_is_refused_unless_mitigation_is_simulated(api, svc, monkeypatch) -> None:
    waiting(svc)
    real = Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", MITIGATION_MODE="real")
    monkeypatch.setattr(runtime_settings, "get_settings", lambda: real)
    res = api.post(URL, json={"confirm": True})
    assert res.status_code == 409 and "simulated" in res.json()["detail"]
    assert count(Investigation) == 1 and count(Alert) == 1


def test_reset_is_refused_while_an_investigation_is_running(api, svc) -> None:
    incident = waiting(svc)
    with svc._exclusive(incident):  # what a worker or an analyst holds
        res = api.post(URL, json={"confirm": True})
    assert res.status_code == 409 and "running" in res.json()["detail"]
    assert count(Investigation) == 1 and count(Alert) == 1 and checkpoints() > 0
    assert api.post(URL, json={"confirm": True}).status_code == 200


def test_a_worker_that_picks_up_a_deleted_incident_is_told_it_is_gone(api, svc) -> None:
    queued = svc.open(new_alert("ws3"))
    assert api.post(URL, json={"confirm": True}).status_code == 200
    with pytest.raises(IncidentGone):
        svc.run(queued)


def test_clearing_the_queue_forgets_what_was_waiting(clean_db, saver) -> None:  # noqa: F811
    q = make_queue(saver, FakeProvider(respond=lambda s, u: verdict()), delay=60)  # workers never started
    alert = new_alert("ws3")
    assert q.submit(alert) is not None
    assert not q.wait_idle(0.1)
    q.clear()
    assert q.wait_idle(1)


def script():
    path = Path(__file__).resolve().parents[2] / "scripts" / "reset_demo.py"
    spec = importlib.util.spec_from_file_location("reset_demo", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_script_asks_first_and_then_does_the_same(clean_db, svc, monkeypatch, capsys) -> None:
    filled(svc)
    before = len(resets())
    monkeypatch.setattr("builtins.input", lambda _prompt: "no")
    assert script().main([]) == 1
    assert count(Investigation) == 2 and "Nothing deleted." in capsys.readouterr().out

    assert script().main(["--yes"]) == 0
    assert count(Investigation) == 0 and count(Alert) == 0
    out = capsys.readouterr().out
    assert "drishti_test" in out and "2 alerts" in out
    (entry,) = resets()[before:]
    assert entry.input_summary == "reset from scripts/reset_demo.py"


def test_the_script_is_refused_in_real_mode(clean_db, svc, monkeypatch, capsys) -> None:
    waiting(svc)
    real = Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", MITIGATION_MODE="real")
    monkeypatch.setattr(runtime_settings, "get_settings", lambda: real)
    assert script().main(["--yes"]) == 1
    assert count(Investigation) == 1 and "Nothing deleted" in capsys.readouterr().out
