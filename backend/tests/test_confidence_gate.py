"""Confidence Gate: the four signals, the weighted score, the dynamic rules, the routes, config, and the host-history lookup."""

import uuid
from datetime import UTC, datetime, timedelta
from itertools import combinations

import pytest
from pydantic import ValidationError

from app.agents.confidence_gate import decide, llm_signal, profile_of, score, weights_used
from app.core.config import Settings
from app.db.investigation_models import Investigation
from app.db.live_models import Alert
from app.db.session import SessionLocal
from app.schemas.gate import SIGNALS, GateWeights
from app.services.history_service import HISTORY_DAYS, HostHistory, host_history
from app.services.sample_alerts import sample_alert

NO_HISTORY = HostHistory(confirmed=0, cleared=0)
DB = {"POSTGRES_USER": "x", "POSTGRES_PASSWORD": "x", "POSTGRES_DB": "x_test"}


def settings(**kw) -> Settings:
    return Settings(_env_file=None, **DB, **kw)


def state(level="high", iforest=0.6, mitre=0.7, llm=0.9, malicious=True, incident_id="inc") -> dict:
    """The gate's inputs; None leaves a signal out."""
    return {
        "incident_id": incident_id,
        "alert": {"host": "WS1", "anomaly_score": iforest,  # no rule status: never the sigma_precise profile
                  "rule_hits": [{"level": level, "detection": "sigma"}] if level else []},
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


@pytest.mark.parametrize(("level", "iforest", "detail"), [
    ("high", 0.6, "sigma rule, level high = 0.85; IF score = 0.60"),
    (None, 0.66, "no rule level; IF score = 0.66"),
    ("critical", None, "sigma rule, level critical = 0.95; no IF score"),
])
def test_the_anomaly_detail_names_both_parts(level, iforest, detail) -> None:
    assert score(state(level=level, iforest=iforest), NO_HISTORY, settings()).signals["anomaly"].detail == detail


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


# --- rule a: an unavailable signal's weight is shared out -------------------------------------------


def test_no_history_gives_a_third_each() -> None:
    b = score(state(), NO_HISTORY, settings())
    assert {n: s.weight for n, s in b.signals.items()} == {"anomaly": 0.3333, "mitre": 0.3333, "llm": 0.3333, "history": 0.0}
    assert b.confidence == pytest.approx((0.85 + 0.7 + 0.9) / 3, abs=1e-4)  # not dragged down by the missing one
    assert b.profile_weights.history == 0.1  # what was configured is still on the record


def test_no_anomaly_score_is_shared_out_in_proportion() -> None:
    b = score(state(level=None, iforest=None), HostHistory(confirmed=2, cleared=0), settings())
    assert {n: s.weight for n, s in b.signals.items()} == {"anomaly": 0.0, "mitre": 0.4286, "llm": 0.4286, "history": 0.1429}
    assert b.confidence == pytest.approx((0.3 * 0.7 + 0.3 * 0.9 + 0.1 * 0.75) / 0.7, abs=1e-4)
    s = b.signals["anomaly"]
    assert s.value is None and s.contribution == 0 and "no rule level" in s.detail


def test_weights_used_always_sum_to_one_in_every_profile_and_combination() -> None:
    s = settings()
    for weights in (s.GATE_WEIGHTS_DEFAULT, s.GATE_WEIGHTS_SIGMA_PRECISE, s.GATE_WEIGHTS_IFOREST_ONLY):
        for r in range(1, len(SIGNALS) + 1):
            for available in combinations(SIGNALS, r):
                used = weights_used(weights, set(available))
                assert sum(used.values()) == pytest.approx(1.0)
                assert all((used[n] > 0) == (n in available) for n in SIGNALS)
                first = available[0]  # the proportions between the remaining signals are kept
                assert all(used[n] / used[first] == pytest.approx(getattr(weights, n) / getattr(weights, first)) for n in available)


def test_a_zero_score_is_a_signal_not_a_missing_one() -> None:
    b = score(state(level=None, iforest=0.0, mitre=0.3, llm=0.4), NO_HISTORY, settings())
    assert b.signals["anomaly"].available and b.signals["anomaly"].weight == 0.3889  # 0.35 / 0.90


def test_no_signal_at_all_goes_to_a_person() -> None:
    b = score(state(level=None, iforest=None, mitre=None, llm=None), NO_HISTORY, settings())
    assert b.decision == "human" and b.confidence == 0 and not any(s.available for s in b.signals.values())


def test_signals_that_carry_no_weight_cannot_dismiss() -> None:
    only_history = settings(GATE_WEIGHTS_DEFAULT=GateWeights(anomaly=0, mitre=0, llm=0, history=1))
    b = score(state(llm=0.9, malicious=False), NO_HISTORY, only_history)
    assert b.decision == "human" and "weight" in b.reason  # not "0.00 is below 0.40, dismiss"


# --- the fail-safe: no automatic decision without all the core evidence ---------------------------------


PERFECT = dict(level="critical", iforest=0.95, mitre=0.95, llm=0.95)
MISSING = {"anomaly": dict(level=None, iforest=None), "mitre": dict(mitre=None), "llm": dict(llm=None)}


def test_with_all_core_evidence_it_may_act_alone_even_without_history() -> None:
    b = score(state(**PERFECT), NO_HISTORY, settings())
    assert b.decision == "auto" and b.missing_core == []


@pytest.mark.parametrize("gone", ["anomaly", "mitre", "llm"])
@pytest.mark.parametrize("history", [NO_HISTORY, HostHistory(confirmed=20, cleared=0)])
def test_missing_core_evidence_is_never_auto_however_high_the_score(gone, history) -> None:
    b = score(state(**{**PERFECT, **MISSING[gone]}), history, settings(CONFIDENCE_THRESHOLD=0.5))
    assert b.confidence >= 0.9 and b.decision == "human" and b.missing_core == [gone]  # rule a still fills in the score


def test_missing_core_evidence_is_not_dismissed_either() -> None:
    b = score(state(level=None, iforest=0.1, mitre=None, llm=0.95, malicious=False), NO_HISTORY, settings())
    assert b.confidence < 0.4 and b.decision == "human" and "mitre" in b.reason


@pytest.mark.parametrize("scenario", ["T1003.001", "T1059"])
def test_losing_chromadb_does_not_make_a_real_alert_automatic(scenario) -> None:
    s = {"incident_id": "i", "alert": sample_alert(scenario).alert.model_dump(mode="json"), "mitre_matches": [],
         "llm_verdict": {"confidence": 0.93, "is_malicious": True}}
    b = score(s, NO_HISTORY, settings())
    assert b.confidence > 0.8 and b.decision == "human"


# --- rule b: the disagreement guard -----------------------------------------------------------------


def test_disagreement_overrides_a_total_above_the_threshold() -> None:
    heavy = settings(GATE_WEIGHTS_DEFAULT=GateWeights(anomaly=0.45, mitre=0.05, llm=0.45, history=0.05))
    b = score(state(level="critical", mitre=0.2, llm=0.95), NO_HISTORY, heavy)
    assert b.confidence > 0.8 and b.decision == "human"
    d = b.disagreement
    assert d.flagged and (d.high, d.low, d.gap, d.limit) == ("anomaly", "mitre", 0.75, 0.5) and "disagree" in b.reason


def test_disagreement_overrides_a_total_below_the_dismiss_line() -> None:
    b = score(state(level=None, iforest=0.1, mitre=0.65, llm=0.9, malicious=False), NO_HISTORY, settings())
    assert b.confidence < 0.4 and b.decision == "human" and b.disagreement.gap == 0.55


@pytest.mark.parametrize(("mitre", "flagged"), [(0.35, False), (0.3499, True), (0.36, False)])
def test_exactly_at_the_limit_is_still_agreement(mitre, flagged) -> None:
    b = score(state(level="high", mitre=mitre, llm=0.8), NO_HISTORY, settings())  # 0.85 - 0.35 in floats is not quite 0.5
    assert b.disagreement.flagged is flagged


def test_history_can_disagree_too_but_a_missing_signal_cannot() -> None:
    often_cleared = HostHistory(confirmed=0, cleared=8)  # 0.1
    assert score(state(), often_cleared, settings()).disagreement.low == "history"
    assert score(state(), often_cleared, settings()).decision == "human"
    b = score(state(mitre=None), NO_HISTORY, settings())  # an absent MITRE match is not a 0.0
    assert b.disagreement.flagged is False and b.disagreement.gap == 0.05
    assert score(state(level=None, iforest=None, mitre=None), NO_HISTORY, settings()).disagreement is None  # only one signal


def test_the_disagreement_limit_is_configurable() -> None:
    assert score(state(level="high", mitre=0.2), NO_HISTORY, settings(GATE_MAX_DISAGREEMENT=0.7)).disagreement.flagged is False


# --- rule c: a weight profile per kind of detection ---------------------------------------------------


def hit(level="high", detection="sigma", status="test") -> dict:
    return {"level": level, "detection": detection, "status": status}


@pytest.mark.parametrize(("hits", "iforest", "profile"), [
    ([hit("high")], 0.6, "sigma_precise"), ([hit("critical", status="stable")], None, "sigma_precise"),
    ([hit("low"), hit("high")], 0.6, "sigma_precise"),  # one precise rule is enough
    ([hit("medium")], 0.6, "default"), ([hit("low")], 0.9, "default"),
    ([hit("high", status="deprecated")], 0.6, "default"), ([hit("high", status="unsupported")], 0.6, "default"),
    ([hit("high", status=None)], 0.6, "default"),  # unknown status: not called precise
    ([hit("high", detection="fallback", status=None)], 0.6, "default"),
    ([], 0.7, "iforest_only"), ([], None, "default"),
])
def test_profile_per_detection_type(hits, iforest, profile) -> None:
    assert profile_of({"rule_hits": hits, "anomaly_score": iforest}) == profile


@pytest.mark.parametrize(("hits", "profile", "expected"), [
    ([hit("high")], "sigma_precise", 0.20 * 0.85 + 0.40 * 0.7 + 0.30 * 0.9 + 0.10 * 0.75),
    ([], "iforest_only", 0.35 * 0.6 + 0.15 * 0.7 + 0.40 * 0.9 + 0.10 * 0.75),
])
def test_the_profile_changes_the_score(hits, profile, expected) -> None:
    s = state()
    s["alert"]["rule_hits"] = hits
    b = score(s, HostHistory(confirmed=2, cleared=0), settings())
    assert b.profile == profile and b.confidence == pytest.approx(expected, abs=1e-4)


def test_missing_signals_are_shared_within_the_chosen_profile() -> None:
    s = state()
    s["alert"]["rule_hits"] = [hit("high")]
    b = score(s, NO_HISTORY, settings())
    assert {n: x.weight for n, x in b.signals.items()} == {"anomaly": 0.2222, "mitre": 0.4444, "llm": 0.3333, "history": 0.0}


def test_profiles_come_from_the_environment(monkeypatch) -> None:
    monkeypatch.setenv("GATE_WEIGHTS_SIGMA_PRECISE", '{"anomaly":1,"mitre":0,"llm":0,"history":0}')
    s = state(level=None)
    s["alert"]["rule_hits"] = [hit("high")]
    assert score(s, NO_HISTORY, settings()).confidence == 0.85


def test_the_rule_status_travels_from_the_rule_file_to_the_alert(sigma_rules) -> None:
    status = {m["filename"]: m["status"] for m in sigma_rules.engine.matchers}
    assert status["t1003_lsass_comsvcs.yml"] == "test" and status["t1033_whoami_system.yml"] == "deprecated"
    lsass = sample_alert("T1003.001").alert.model_dump(mode="json")
    assert {h["status"] for h in lsass["rule_hits"]} == {"test"} and profile_of(lsass) == "sigma_precise"
    assert profile_of(sample_alert("T1033").alert.model_dump(mode="json")) == "default"  # its rule is deprecated
    assert profile_of(sample_alert("T1059").alert.model_dump(mode="json")) == "default"  # a fallback check, level high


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
    assert out["audit"][0]["event"] == "gate_decision" and out["audit"][0]["details"] == out["confidence_breakdown"]
    assert out["action"] is None and out["audit"][1]["event"] == "no_action_planned"
