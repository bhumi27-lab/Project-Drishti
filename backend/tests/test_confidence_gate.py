"""Confidence Gate: the four signals, the weighted score, the routes, config, and the host-history lookup."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.agents.confidence_gate import decide, llm_signal, score
from app.core.config import Settings
from app.db.investigation_models import Investigation
from app.db.live_models import Alert
from app.db.session import SessionLocal
from app.schemas.gate import GateWeights
from app.services.history_service import HISTORY_DAYS, HostHistory, host_history

NO_HISTORY = HostHistory(confirmed=0, cleared=0)
DB = {"POSTGRES_USER": "x", "POSTGRES_PASSWORD": "x", "POSTGRES_DB": "x_test"}


def settings(**kw) -> Settings:
    return Settings(_env_file=None, **DB, **kw)


def state(level="high", iforest=0.6, mitre=0.7, llm=0.9, malicious=True, incident_id="inc") -> dict:
    """The gate's inputs; None leaves a signal out."""
    return {
        "incident_id": incident_id,
        "alert": {"host": "WS1", "anomaly_score": iforest, "rule_hits": [{"level": level, "detection": "sigma"}] if level else []},
        "mitre_matches": [{"technique_id": "T1003.001", "similarity": mitre}, {"technique_id": "T1003", "similarity": 0.1}] if mitre is not None else [],
        "llm_verdict": {"confidence": llm, "is_malicious": malicious} if llm is not None else {},
    }


def test_the_baseline_formula_by_hand() -> None:
    b = score(state(), HostHistory(confirmed=2, cleared=0), settings())
    # 0.30*0.85 + 0.30*0.70 + 0.30*0.90 + 0.10*0.75
    assert b.confidence == pytest.approx(0.81) and b.decision == "auto" and b.profile == "default"
    assert {n: s.value for n, s in b.signals.items()} == {"anomaly": 0.85, "mitre": 0.7, "llm": 0.9, "history": 0.75}
    assert {n: s.weight for n, s in b.signals.items()} == {"anomaly": 0.3, "mitre": 0.3, "llm": 0.3, "history": 0.1}
    assert sum(s.contribution for s in b.signals.values()) == pytest.approx(b.confidence, abs=1e-3)
    assert b.threshold == 0.8 and b.dismiss_threshold == 0.4 and "0.81" in b.reason


@pytest.mark.parametrize(("level", "iforest", "expected"), [
    ("low", None, 0.40), ("medium", None, 0.60), ("high", None, 0.85), ("critical", None, 0.95),
    ("low", 0.66, 0.66),  # the stronger of the two wins
    ("high", 0.66, 0.85), (None, 0.66, 0.66), (None, None, None), (None, 0.0, 0.0),
])
def test_anomaly_is_the_stronger_of_rule_level_and_isolation_forest(level, iforest, expected) -> None:
    assert score(state(level=level, iforest=iforest), NO_HISTORY, settings()).signals["anomaly"].value == expected


def test_the_strongest_of_several_rules_counts() -> None:
    s = state(iforest=None)
    s["alert"]["rule_hits"] = [{"level": "low", "detection": "sigma"}, {"level": "critical", "detection": "sigma"}, {"level": "high", "detection": "sigma"}]
    assert score(s, NO_HISTORY, settings()).signals["anomaly"].value == 0.95


def test_a_confident_benign_verdict_lowers_the_score() -> None:
    assert llm_signal({"confidence": 0.9, "is_malicious": True})[0] == 0.9
    assert llm_signal({"confidence": 0.9, "is_malicious": False})[0] == pytest.approx(0.1)
    assert llm_signal({})[0] is None


@pytest.mark.parametrize(("value", "malicious", "expected"), [
    (0.80, True, "auto"), (0.7999, True, "human"), (0.95, True, "auto"),
    (0.40, True, "human"), (0.60, False, "human"),
    (0.39, False, "dismiss"), (0.40, False, "human"),
    (0.39, True, "human"),  # weak, but the Detective says malicious
    (0.95, False, "human"),  # strong, but the Detective says benign
])
def test_routes_and_their_boundaries(value, malicious, expected) -> None:
    llm = value if malicious else 1 - value
    b = score(state(level=None, iforest=value, mitre=value, llm=llm, malicious=malicious), NO_HISTORY,
              settings(GATE_WEIGHTS_DEFAULT=GateWeights(anomaly=0.3, mitre=0.4, llm=0.3, history=0)))
    assert b.confidence == pytest.approx(value) and b.decision == expected, b.reason


def test_without_a_verdict_a_person_decides_whatever_the_score() -> None:
    b = score(state(level="critical", mitre=1.0, llm=None), HostHistory(confirmed=50, cleared=0), settings())
    assert b.decision == "human" and b.is_malicious is None and "no verdict" in b.reason


def test_missing_signals_are_marked_not_invented() -> None:
    b = score(state(level=None, iforest=None, mitre=None), NO_HISTORY, settings())
    assert [n for n, s in b.signals.items() if not s.available] == ["anomaly", "mitre", "history"]
    assert all(b.signals[n].contribution == 0 and b.signals[n].detail for n in ("anomaly", "mitre", "history"))


def test_thresholds_weights_and_levels_come_from_the_environment(monkeypatch) -> None:
    monkeypatch.setenv("CONFIDENCE_THRESHOLD", "0.6")
    monkeypatch.setenv("DISMISS_THRESHOLD", "0.2")
    monkeypatch.setenv("GATE_WEIGHTS_DEFAULT", '{"anomaly":0.5,"mitre":0.25,"llm":0.25,"history":0}')
    monkeypatch.setenv("GATE_SIGMA_LEVELS", '{"high":0.5}')
    b = score(state(iforest=None, mitre=0.6, llm=0.8), NO_HISTORY, settings())
    assert b.confidence == pytest.approx(0.5 * 0.5 + 0.25 * 0.6 + 0.25 * 0.8) and b.decision == "auto"
    assert b.threshold == 0.6 and b.profile_weights.anomaly == 0.5


def test_bad_gate_settings_are_refused_without_printing_the_key(monkeypatch) -> None:
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-SECRET")
    for name, value, message in [
        ("GATE_WEIGHTS_DEFAULT", '{"anomaly":0.5,"mitre":0.5,"llm":0.5,"history":0}', "sum to 1"),
        ("GATE_WEIGHTS_DEFAULT", '{"anomaly":1.2,"mitre":-0.2,"llm":0,"history":0}', "greater than or equal to 0"),
        ("CONFIDENCE_THRESHOLD", "0.3", "must not be above"),
        ("CONFIDENCE_THRESHOLD", "80", "less than or equal to 1"),
    ]:
        with monkeypatch.context() as m:
            m.setenv(name, value)
            with pytest.raises(ValidationError, match=message) as err:
                settings()
        assert "SECRET" not in str(err.value)


# --- history ----------------------------------------------------------------------------------------


def test_history_score_is_careful_with_few_reviews() -> None:
    assert NO_HISTORY.score is None
    assert HostHistory(confirmed=1, cleared=0).score == pytest.approx(2 / 3)
    assert HostHistory(confirmed=0, cleared=1).score == pytest.approx(1 / 3)
    assert HostHistory(confirmed=8, cleared=0).score == pytest.approx(0.9)


def add_incident(host: str, status: str, closed_days_ago: float = 0) -> uuid.UUID:
    now = datetime.now(UTC)
    with SessionLocal() as db:
        alert = Alert(host=host, correlation_key="T1003", rule_title="r", severity="high", detection="sigma", first_seen=now, last_seen=now)
        db.add(alert)
        db.flush()
        inc = Investigation(alert_id=alert.id, status=status, stage="closed", summary="s", severity="high",
                            closed_at=now - timedelta(days=closed_days_ago))
        db.add(inc)
        db.commit()
        return inc.id


def test_only_recent_analyst_decisions_on_the_same_host_count(clean_db) -> None:
    this = add_incident("WS1", "approved")
    add_incident("ws1", "approved")  # Windows host names are case-insensitive
    add_incident("WS1", "rejected")
    for status in ("blocked", "dismissed", "escalated", "open"):  # the gate's own decisions, or undecided
        add_incident("WS1", status)
    add_incident("WS2", "approved")
    add_incident("WS1", "approved", closed_days_ago=HISTORY_DAYS + 1)
    with SessionLocal() as db:
        assert host_history(db, "WS1", exclude=this) == HostHistory(confirmed=1, cleared=1)
        assert host_history(db, "WS9") == NO_HISTORY


def test_the_node_reads_history_and_audits_the_breakdown(clean_db) -> None:
    add_incident("WS1", "approved")
    out = decide(state(incident_id=str(uuid.uuid4())), settings=settings())
    assert out["confidence_breakdown"]["signals"]["history"]["value"] == pytest.approx(0.6667)
    assert out["confidence"] == out["confidence_breakdown"]["confidence"] == 0.8017 and out["decision"] == "auto"
    assert out["audit"][-1]["event"] == "gate_decision" and out["audit"][-1]["details"] == out["confidence_breakdown"]
