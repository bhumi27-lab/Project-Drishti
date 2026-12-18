"""PUT /settings (Phase 7 item 5): the dashboard changes the gate's threshold and the mitigation mode, never beyond .env."""

import pytest
from sqlalchemy import select

from app.core.config import Settings
from app.db.investigation_models import Action, AuditLog
from app.db.session import SessionLocal
from app.schemas.approval import Review
from app.services import runtime_settings
from app.services.runtime_settings import current_settings
from tests.test_approvals_api import make_service, saver, waiting  # noqa: F401  (saver is a fixture)
from tests.test_scenarios_e2e import Run

URL = "/api/v1/settings"


def env(**values) -> Settings:
    return Settings(_env_file=None, POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", **values)


@pytest.fixture
def simulated_server(monkeypatch) -> Settings:
    s = env(MITIGATION_MODE="simulated")
    monkeypatch.setattr(runtime_settings, "get_settings", lambda: s)
    return s


@pytest.fixture
def real_server(monkeypatch) -> Settings:
    s = env(MITIGATION_MODE="real")
    monkeypatch.setattr(runtime_settings, "get_settings", lambda: s)
    return s


def audit_rows() -> list[AuditLog]:
    with SessionLocal() as db:
        return list(db.scalars(select(AuditLog).where(AuditLog.event == "settings_changed").order_by(AuditLog.id)))


@pytest.fixture
def clean_audit(clean_db):
    with SessionLocal() as db:
        db.query(AuditLog).filter(AuditLog.event == "settings_changed").delete()
        db.commit()


def test_threshold_change_applies_and_is_audited(client, clean_audit, simulated_server) -> None:
    res = client.put(URL, json={"confidence_threshold": 0.75})
    assert res.status_code == 200, res.text
    assert res.json() == {"confidence_threshold": 0.75, "mitigation_mode": "simulated", "real_allowed": False}
    assert client.get(URL).json()["confidence_threshold"] == 0.75
    assert current_settings().CONFIDENCE_THRESHOLD == 0.75 and current_settings().DISMISS_THRESHOLD == simulated_server.DISMISS_THRESHOLD
    (row,) = audit_rows()
    assert (row.actor, row.investigation_id, row.result) == ("operator", None, "saved")
    assert row.details == {"setting": "CONFIDENCE_THRESHOLD", "from": 0.8, "to": 0.75}
    assert client.put(URL, json={"confidence_threshold": 0.75}).status_code == 200
    assert len(audit_rows()) == 1  # no change, no entry
    assert client.put(URL, json={}).json()["confidence_threshold"] == 0.75


def test_refused_changes_change_nothing(client, clean_audit, simulated_server) -> None:
    low = client.put(URL, json={"confidence_threshold": 0.2})
    assert low.status_code == 409 and "dismiss threshold" in low.json()["detail"]
    real = client.put(URL, json={"mitigation_mode": "real"})
    assert real.status_code == 409 and "MITIGATION_MODE=real" in real.json()["detail"]
    both = client.put(URL, json={"confidence_threshold": 0.7, "mitigation_mode": "real"})
    assert both.status_code == 409  # all or nothing
    for bad in ({"confidence_threshold": 1.5}, {"mitigation_mode": "chaos"}):
        assert client.put(URL, json=bad).status_code == 422
    assert client.get(URL).json() == {"confidence_threshold": 0.8, "mitigation_mode": "simulated", "real_allowed": False}
    assert audit_rows() == [] and current_settings().MITIGATION_MODE == "simulated"


def test_real_mode_only_when_the_server_allows_it_and_it_still_executes_nothing(client, clean_audit, real_server, saver) -> None:  # noqa: F811
    assert client.put(URL, json={"mitigation_mode": "simulated"}).json() == {
        "confidence_threshold": 0.8, "mitigation_mode": "simulated", "real_allowed": True}
    assert client.put(URL, json={"mitigation_mode": "real"}).json()["mitigation_mode"] == "real"
    assert [r.details["to"] for r in audit_rows()] == ["simulated", "real"]

    svc = make_service(saver)  # the Bouncer reads the dashboard's mode
    incident = waiting(svc)
    out = svc.resume(incident, Review(decision="approve", analyst="asha"))
    assert out is not None
    with SessionLocal() as db:
        (action,) = db.scalars(select(Action))
    assert (action.success, action.mode) == (False, "real") and "no adapter" in action.detail  # refused, nothing touched


def test_the_gate_uses_the_new_threshold(clean_db, api_client, saver, sigma_rules) -> None:  # noqa: F811
    """T1003.001 scores 0.7947: a person decides at 0.80; at 0.79 the Bouncer acts alone (simulated)."""
    assert api_client.put(URL, json={"confidence_threshold": 0.79}).status_code == 200
    run = Run("T1003.001", saver, sigma_rules)
    inc, alert = run.incidents()["T1003"]
    assert (inc.decision, inc.stage, inc.status) == ("auto", "closed", "blocked")
    assert inc.confidence_breakdown["threshold"] == 0.79
    with SessionLocal() as db:
        (action,) = db.scalars(select(Action))
    assert (action.type, action.target, action.mode, action.executed_by, action.success) == ("isolate_host", alert.host, "simulated", "bouncer", True)
