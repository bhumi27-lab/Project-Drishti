"""Sigma hits and MITRE tags passed on: alerts.rule_hits / alerts.mitre_hints, and the Detective's sigma_hint."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest

from app.agents.watcher import Detection, merge_rule_hit, mitre_hints_of
from app.ingest.normalize import normalize_file
from app.schemas.alert import AlertOut, RuleHitOut, SigmaHint
from app.services.event_pipeline import REPLAY_DIR
from tests.test_watcher import run_and_wait

SIGMA = Detection(
    key="t1003_lsass_comsvcs.yml",
    rule_title="Lsass Memory Dump via Comsvcs DLL",
    rule_file="t1003_lsass_comsvcs.yml",
    technique_id="T1003.001",
    technique_name="OS Credential Dumping: LSASS Memory",
    severity="high",
    detection="sigma",
    rule_id="a49fa4d5-11db-418c-8473-1e014a8dd462",
    techniques=("T1003.001",),
    tactics=("credential-access",),
)
FALLBACK = Detection(
    key="fallback:T1059", rule_title="Encoded PowerShell command line", rule_file=None, technique_id="T1059",
    technique_name=None, severity="high", detection="fallback", techniques=("T1059",),
)


# --- merging (pure) ---------------------------------------------------------------------


def test_a_first_hit_becomes_one_entry() -> None:
    assert merge_rule_hit([], SIGMA) == [
        {"rule_id": SIGMA.rule_id, "rule_file": "t1003_lsass_comsvcs.yml", "title": "Lsass Memory Dump via Comsvcs DLL",
         "level": "high", "status": None, "detection": "sigma", "techniques": ["T1003.001"], "tactics": ["credential-access"], "hits": 1}
    ]


def test_repeat_hits_count_up_and_other_rules_add_entries() -> None:
    hits = merge_rule_hit(merge_rule_hit(merge_rule_hit([], SIGMA), SIGMA), FALLBACK)
    assert [(h["title"], h["hits"]) for h in hits] == [("Lsass Memory Dump via Comsvcs DLL", 2), ("Encoded PowerShell command line", 1)]
    assert merge_rule_hit(hits, FALLBACK)[1]["hits"] == 2  # a fallback entry is found by its technique


def test_merging_never_mutates_the_stored_list() -> None:
    stored = merge_rule_hit([], SIGMA)
    merge_rule_hit(stored, SIGMA)
    assert stored[0]["hits"] == 1  # a new list each time: SQLAlchemy only saves a JSONB column it sees replaced


def test_mitre_hints_are_unique_in_first_seen_order() -> None:
    hits = [{"techniques": ["T1053.005", "T1059.001"]}, {"techniques": ["T1059.001", "T1036.005"]}, {"techniques": []}]
    assert mitre_hints_of(hits) == ["T1053.005", "T1059.001", "T1036.005"]


def test_sigma_detections_carry_the_rules_metadata(sigma_rules) -> None:
    from app.agents.watcher import WatcherLite

    w = WatcherLite(None, None, sigma_rules)  # type: ignore[arg-type]
    found = {d.key: d for e in normalize_file(REPLAY_DIR / "attacks/T1003.001.xml") for d in w.detect(e)}
    comsvcs = found["t1003_lsass_comsvcs.yml"]
    assert UUID(comsvcs.rule_id)  # the Sigma rule's own id
    assert comsvcs.techniques == ("T1003.001",) and "credential-access" in comsvcs.tactics


# --- stored and served -------------------------------------------------------------------------


def test_alerts_carry_their_rule_hits_and_mitre_hints(client, replay_service) -> None:
    run_and_wait(client, replay_service, "T1003.001")
    run_and_wait(client, replay_service, "T1059")
    alerts = {a["rule_title"]: a for a in client.get("/api/v1/alerts").json()}

    lsass = alerts["Lsass Memory Dump via Comsvcs DLL"]  # both LSASS rules feed one T1003 alert
    memdump, hit = lsass["rule_hits"]  # first-seen order: memdump fired first
    assert hit["rule_file"] == "t1003_lsass_comsvcs.yml" and hit["level"] == "high" and hit["detection"] == "sigma"
    assert UUID(hit["rule_id"]) and hit["techniques"] == ["T1003.001"] and "credential-access" in hit["tactics"]
    assert hit["hits"] == 2 and memdump["rule_file"] == "t1003_lsass_memdump.yml" and memdump["hits"] == 6
    assert lsass["hit_count"] == 7  # events, not rule hits: one event fired both rules
    assert lsass["mitre_hints"] == ["T1003.001"]

    fallback = alerts["Encoded PowerShell command line"]
    (fb,) = fallback["rule_hits"]
    assert fb["detection"] == "fallback" and fb["rule_id"] is None and fb["rule_file"] is None
    assert fb["techniques"] == ["T1059"] and fb["hits"] == fallback["hit_count"] == 13
    assert fallback["mitre_hints"] == ["T1059"]


def test_the_live_alert_message_carries_the_hints_too(client, replay_service) -> None:
    with client.websocket_connect("/api/v1/ws/events") as ws:
        client.post("/api/v1/replay/scenario", json={"scenario": "T1021.002", "speed": 100_000, "min_duration_seconds": 0})
        msg = next(m for m in iter(ws.receive_json, None) if m["type"] == "alert")
    assert msg["data"]["mitre_hints"] == ["T1021.002"] and msg["data"]["rule_hits"][0]["hits"] >= 1


# --- the Detective's sigma_hint -------------------------------------------------------------------


def alert_with(*kinds: str) -> AlertOut:
    now = datetime.now(UTC)
    rules = [RuleHitOut(rule_id=None, rule_file=None, title=f"r{i}", level="low", detection=k, techniques=[f"T100{i}"], tactics=[], hits=1)  # type: ignore[arg-type]
             for i, k in enumerate(kinds)]
    return AlertOut(id=uuid4(), created_at=now, host="h", correlation_key="T1000", rule_title="r0", rule_file=None, technique_id="T1000", technique_name=None,
                    severity="medium", detection=kinds[0], anomaly_score=None, status="new", first_seen=now, last_seen=now,  # type: ignore[arg-type]
                    event_ids=[], hit_count=len(kinds), scenario=None, rule_hits=rules, mitre_hints=[r.techniques[0] for r in rules])


def test_sigma_hint_is_built_from_an_alert_and_is_never_verified(client, replay_service) -> None:
    run_and_wait(client, replay_service, "T1003.001")
    alert = AlertOut.model_validate(next(a for a in client.get("/api/v1/alerts").json() if a["severity"] == "high"))
    hint = SigmaHint.from_alert(alert)
    assert hint.verified is False and hint.detection == "sigma"
    assert hint.alert_id == alert.id and hint.host == alert.host and hint.severity == "high"
    assert hint.techniques == alert.mitre_hints == ["T1003.001"] and hint.rules == alert.rule_hits
    state_value = hint.model_dump(mode="json")  # what goes into IncidentState.sigma_hint
    assert state_value["verified"] is False
    assert {r["title"] for r in state_value["rules"]} == {"Lsass Memory Dump via Comsvcs DLL", "Potential Credential Dumping Activity Via LSASS"}


@pytest.mark.parametrize(("kinds", "expected"), [(("sigma",), "sigma"), (("fallback",), "fallback"), (("sigma", "fallback"), "mixed")])
def test_sigma_hint_says_whether_real_sigma_fired(kinds: tuple[str, ...], expected: str) -> None:
    hint = SigmaHint.from_alert(alert_with(*kinds))
    assert hint.detection == expected and hint.techniques == [f"T100{i}" for i in range(len(kinds))]


def test_incident_state_has_a_sigma_hint_slot() -> None:
    from app.orchestration.state import IncidentState

    assert "sigma_hint" in IncidentState.__annotations__
