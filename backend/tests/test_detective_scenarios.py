"""The Detective on the fixed sample alert of each of the 6 scenarios, with a fake LLM (no network).

The sample alerts are built from the replay slices exactly as the live Watcher merges
them (``services/sample_alerts.py``, stable ids). A fake "analyst" provider reads the
prompt it is given, checks it, and answers per docs/PROJECT_PLAN.md section 8; for
PsExec and process injection it first asks the Watcher for more context, so the loop
runs against PostgreSQL too.
"""

import json
import re

import pytest

from app.agents.detective import Detective, after_detective, detective_node
from app.agents.watcher import fetch_context
from app.orchestration.graph import build_investigation_graph
from app.orchestration.state import new_incident_state
from app.rag.retriever import MitreMatch, Retrieval
from app.schemas.alert import SigmaHint
from app.services.sample_alerts import SCENARIOS, sample_alert
from app.services.log_service import save_event
from tests.fakes import FakeProvider

# Official ATT&CK v20.1 names (so these tests need no download).
KNOWN = {
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1033": "System Owner/User Discovery",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1055": "Process Injection",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
}

# The fixed sample alerts: what the Watcher raises for each slice.
FACTS = {
    "T1003.001": ("win-dc-807.attackrange.local", "high", "sigma", 7, {"procdump.exe", "procdump64.exe", "rundll32.exe", "Outflank-Dumpert.exe"}),
    "T1021.002": ("win-dc-469.attackrange.local", "low", "fallback", 2, {"PsExec.exe"}),
    "T1033": ("win-dc-875.attackrange.local", "low", "sigma", 2, {"whoami.exe"}),
    "T1053.005": ("win-dc-893.attackrange.local", "low", "sigma", 4, {"schtasks.exe"}),
    "T1055": ("win-dc-177.attackrange.local", "medium", "fallback", 3, {"artifact_trickbot_ryuk.exe", "gpupdate.exe"}),
    "T1059": ("win-dc-974.attackrange.local", "high", "fallback", 13, {"powershell.exe"}),
}

# What the fake analyst concludes (section 8: expected route and action), keyed by the hinted technique.
ANSWERS = {
    "T1003.001": dict(technique_id="T1003.001", is_malicious=True, confidence=0.93, suggested_action="isolate_host", agrees_with_hint=True),
    "T1055": dict(technique_id="T1055", is_malicious=True, confidence=0.86, suggested_action="isolate_host", agrees_with_hint=True),
    "T1059": dict(technique_id="T1059.001", is_malicious=True, confidence=0.88, suggested_action="kill_process", agrees_with_hint=True),
    "T1021.002": dict(technique_id="T1021.002", is_malicious=True, confidence=0.55, suggested_action="block_ip", agrees_with_hint=True),
    "T1053.005": dict(technique_id="T1053.005", is_malicious=True, confidence=0.6, suggested_action="kill_process", agrees_with_hint=True),
    "T1033": dict(technique_id="T1033", is_malicious=False, confidence=0.7, suggested_action="none", agrees_with_hint=True),
}
ASKS_FOR_CONTEXT = {"T1021.002": {"process": "psexec.exe"}, "T1055": {"process": "artifact_trickbot_ryuk.exe"}}


def data_of(user: str) -> dict:
    m = re.search(r"<<<DATA ([0-9a-f]{16})>>>\n(.*)\n<<<END DATA \1>>>", user, re.DOTALL)
    assert m, "the prompt has no data block"
    return json.loads(m.group(2))


def analyst(system: str, user: str) -> dict:
    """Reads the prompt like a model would and answers. Fails the test if the prompt is wrong."""
    data = data_of(user)
    assert "UNVERIFIED" in system
    assert data["sigma_hint"]["verified"] is False
    assert "scenario" not in data["alert"]  # the answer key never reaches the model
    assert data["events"] and data["mitre_matches"]
    (hint,) = data["sigma_hint"]["techniques"]
    answer = {**ANSWERS[hint], "technique_name": "as the model spells it",
              "reasoning": f"{len(data['events'])} event(s) on {data['alert']['host']}: "
                           + ", ".join(sorted({(e.get('process') or '?').rsplit(chr(92), 1)[-1] for e in data["events"]})) + ".",
              "needs_more_context": False, "context_query": None}
    if hint in ASKS_FOR_CONTEXT and not data["related_events"]:
        answer.update(needs_more_context=True, context_query=ASKS_FOR_CONTEXT[hint], confidence=0.4)
    return answer


class HintRetriever:
    """Returns the hinted technique as both the direct and the top semantic match."""

    def retrieve(self, hints, events, k=None) -> Retrieval:
        matches = [MitreMatch(technique_id=h, name=KNOWN[h], full_name=KNOWN[h], tactics=[], tactic_names=[], platforms=["Windows"],
                              url=None, similarity=0.6, source="both", excerpt=f"{h} {KNOWN[h]}") for h in hints]
        return Retrieval(query="evidence", hinted=matches, semantic=matches, missing_hints=[])


# --- the fixed sample alerts -----------------------------------------------------------------------


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_the_fixed_sample_alert(scenario: str) -> None:
    host, severity, detection, n, processes = FACTS[scenario]
    s = sample_alert(scenario)
    a = s.alert
    assert (a.host, a.severity, a.detection, a.hit_count) == (host, severity, detection, n)
    assert a.mitre_hints == [scenario] and a.correlation_key == scenario.split(".")[0]
    assert {e["process"].rsplit("\\", 1)[-1] for e in s.events} == processes
    assert [str(i) for i in a.event_ids] == [e["id"] for e in s.events]
    assert sample_alert(scenario) == s  # fixed: same ids, same content on every build


# --- the Detective on each scenario ----------------------------------------------------------------


@pytest.fixture
def slice_in_db(clean_db):
    """Store one scenario's slice (original times) so fetch_context has its history."""
    from app.db.session import SessionLocal
    from app.ingest.normalize import normalize_file
    from app.services.event_pipeline import REPLAY_DIR

    def load(scenario: str) -> None:
        with SessionLocal() as db:
            for e in normalize_file(REPLAY_DIR / "attacks" / f"{scenario}.xml"):
                save_event(db, e)

    return load


def investigate(scenario: str) -> tuple[dict, FakeProvider]:
    s = sample_alert(scenario)
    state = new_incident_state(f"inc-{scenario}", s.alert.model_dump(mode="json"), s.events,
                               SigmaHint.from_alert(s.alert).model_dump(mode="json"))
    provider = FakeProvider(respond=analyst)
    graph = build_investigation_graph(detective_node(Detective(provider, KNOWN), HintRetriever()), fetch_context)
    return graph.invoke(state), provider


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_the_detective_on_each_scenario(scenario: str, slice_in_db) -> None:
    slice_in_db(scenario)
    final, provider = investigate(scenario)
    v = final["llm_verdict"]
    expected = ANSWERS[scenario]
    assert v["route"] == "gate" and after_detective(final) == "gate"
    assert (v["technique_id"], v["is_malicious"], v["confidence"], v["suggested_action"]) == (
        expected["technique_id"], expected["is_malicious"], expected["confidence"], expected["suggested_action"])
    assert v["technique_name"] == KNOWN[expected["technique_id"]]  # the official name, not the model's spelling
    assert v["provider"] == "fake" and v["errors"] == []

    asked = scenario in ASKS_FOR_CONTEXT
    assert final["context_requests"] == (1 if asked else 0)
    assert len(provider.calls) == (2 if asked else 1)
    kinds = [a["event"] for a in final["audit"]]
    assert kinds == (["mitre_retrieved", "verdict", "context_fetched", "verdict"] if asked else ["mitre_retrieved", "verdict"])
    if asked:
        fetched = next(a for a in final["audit"] if a["event"] == "context_fetched")["details"]
        assert fetched["total"] > 0 and fetched["query"]["host"] == FACTS[scenario][0]
        assert data_of(provider.calls[1]["user"])["related_events"]  # the context reached the second prompt


def test_together_the_six_cover_every_outcome(slice_in_db) -> None:
    verdicts = {}
    for scenario in SCENARIOS:
        slice_in_db(scenario)
        verdicts[scenario] = investigate(scenario)[0]["llm_verdict"]
    assert sum(v["is_malicious"] for v in verdicts.values()) == 5
    assert {v["suggested_action"] for v in verdicts.values()} == {"isolate_host", "kill_process", "block_ip", "none"}
    assert verdicts["T1059"]["technique_id"] == "T1059.001"  # the model may refine the hinted parent technique


def test_a_scenario_prompt_has_every_event_and_nothing_outside_the_block() -> None:
    s = sample_alert("T1059")
    provider = FakeProvider(respond=analyst)
    Detective(provider, KNOWN).assess(s.alert.model_dump(mode="json"), SigmaHint.from_alert(s.alert).model_dump(mode="json"),
                                      s.events, [], [{"technique_id": "T1059", "full_name": KNOWN["T1059"], "similarity": 0.18}])
    user = provider.calls[0]["user"]
    data = data_of(user)
    assert len(data["events"]) == 13 and data["events_not_shown"] == 0
    outside = re.sub(r"<<<DATA [0-9a-f]{16}>>>.*<<<END DATA [0-9a-f]{16}>>>", "", user, flags=re.DOTALL)
    assert "-EC" not in outside and "powershell" not in outside.lower()  # log text appears only inside the block
