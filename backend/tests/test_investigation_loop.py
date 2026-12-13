"""The Detective <-> Watcher context-request loop (max 2) as a LangGraph graph, with real fetch_context on PostgreSQL."""

import pytest

from app.agents.detective import Detective, after_detective, detective_node
from app.agents.watcher import MAX_CONTEXT_REQUESTS, fetch_context
from app.llm.provider import LLMUnavailable
from app.orchestration.graph import build_investigation_graph
from app.orchestration.state import new_incident_state
from app.rag.retriever import MitreMatch, Retrieval
from app.schemas.alert import SigmaHint
from app.services.log_service import save_event
from app.schemas.event import NormalizedEvent
from app.services.sample_alerts import sample_alert
from tests.fakes import FakeProvider, verdict

KNOWN = {"T1003": "OS Credential Dumping", "T1003.001": "OS Credential Dumping: LSASS Memory"}
SAMPLE = sample_alert("T1003.001")


class FakeRetriever:
    def __init__(self, fail: bool = False) -> None:
        self.calls = 0
        self.fail = fail

    def retrieve(self, hints, events, k=None) -> Retrieval:
        self.calls += 1
        if self.fail:
            raise RuntimeError("ChromaDB is not reachable at localhost:8001")
        m = MitreMatch(technique_id="T1003.001", name="LSASS Memory", full_name="OS Credential Dumping: LSASS Memory",
                       tactics=["credential-access"], tactic_names=["Credential Access"], platforms=["Windows"], url=None,
                       similarity=0.666, source="both", excerpt="T1003.001 OS Credential Dumping: LSASS Memory ...")
        return Retrieval(query="Process accessed another process's memory ...", hinted=[m], semantic=[m], missing_hints=[])


@pytest.fixture
def lsass_logs(clean_db) -> None:
    """The T1003.001 slice in the database (original times), so fetch_context has history to find."""
    from app.db.session import SessionLocal
    from app.ingest.normalize import normalize_file
    from app.services.event_pipeline import REPLAY_DIR

    with SessionLocal() as db:
        for e in normalize_file(REPLAY_DIR / "attacks/T1003.001.xml"):
            save_event(db, e)


def start_state() -> dict:
    alert = SAMPLE.alert.model_dump(mode="json")
    return new_incident_state("inc-1", alert, SAMPLE.events, SigmaHint.from_alert(SAMPLE.alert).model_dump(mode="json"))


def run(*replies, retriever=None):
    provider = FakeProvider(*replies)
    retriever = retriever if retriever is not None else FakeRetriever()
    graph = build_investigation_graph(detective_node(Detective(provider, KNOWN), retriever), fetch_context)
    return graph.invoke(start_state()), provider, retriever


ASK = verdict(needs_more_context=True, context_query={"process": "rundll32.exe"}, confidence=0.5)


def events_of(state) -> list[str]:
    return [a["event"] for a in state["audit"]]


def test_no_context_needed_goes_straight_to_the_gate(lsass_logs) -> None:
    final, provider, retriever = run(verdict())
    assert len(provider.calls) == 1 and retriever.calls == 1
    assert final["llm_verdict"]["route"] == "gate" and final["llm_verdict"]["technique_id"] == "T1003.001"
    assert final["context_requests"] == 0 and final["related_events"] == []
    assert final["mitre_matches"][0]["technique_id"] == "T1003.001"
    assert events_of(final) == ["mitre_retrieved", "verdict"]


def test_one_request_fetches_context_and_asks_again(lsass_logs) -> None:
    final, provider, retriever = run(ASK, verdict(confidence=0.92))
    assert len(provider.calls) == 2 and retriever.calls == 1  # MITRE retrieval happens once per incident
    assert final["context_requests"] == 1 and final["llm_verdict"]["route"] == "gate"
    assert final["llm_verdict"]["confidence"] == 0.92
    chains = [r for r in final["related_events"] if r["kind"] == "process_chain"]
    assert chains and chains[0]["links"][0]["image"].lower().endswith("rundll32.exe")
    second_prompt = provider.calls[1]["user"]
    assert "process_chain" in second_prompt and "comsvcs" in second_prompt.lower()  # the context reached the model
    assert "process_chain" not in provider.calls[0]["user"]
    assert events_of(final) == ["mitre_retrieved", "verdict", "context_fetched", "verdict"]
    fetched = next(a for a in final["audit"] if a["event"] == "context_fetched")
    assert fetched["details"]["query"]["process"] == "rundll32.exe"
    assert fetched["details"]["query"]["host"] == SAMPLE.alert.host  # filled in from the alert


def test_the_loop_stops_after_two_requests(lsass_logs) -> None:
    final, provider, _ = run(ASK, ASK, ASK, ASK)
    assert len(provider.calls) == 3  # ask, ask, then the third verdict goes on as it is
    assert final["context_requests"] == MAX_CONTEXT_REQUESTS == 2
    assert final["llm_verdict"]["route"] == "gate" and final["llm_verdict"]["needs_more_context"] is True
    assert events_of(final).count("context_fetched") == 2
    assert after_detective(final) == "gate"


def test_a_provider_that_is_down_ends_with_a_human(lsass_logs) -> None:
    final, provider, _ = run(LLMUnavailable("Ollama is not running at http://localhost:11434"))
    assert len(provider.calls) == 1 and final["llm_verdict"]["route"] == "human"
    assert final["context_requests"] == 0 and "Ollama is not running" in final["llm_verdict"]["reason"]
    assert after_detective(final) == "human"


def test_bad_replies_after_a_context_request_still_end_with_a_human(lsass_logs) -> None:
    final, provider, _ = run(ASK, "no idea", "still no JSON")
    assert len(provider.calls) == 3 and final["context_requests"] == 1
    assert final["llm_verdict"]["route"] == "human" and after_detective(final) == "human"
    assert events_of(final)[-1] == "routed_to_human"


def test_retrieval_failure_is_audited_and_the_detective_still_runs(lsass_logs) -> None:
    final, provider, retriever = run(ASK, verdict(), retriever=FakeRetriever(fail=True))
    assert retriever.calls == 1 and final["mitre_matches"] == []  # not retried on the second visit
    assert events_of(final)[0] == "retrieval_failed" and final["llm_verdict"]["route"] == "gate"
    assert '"mitre_matches": []' in provider.calls[0]["user"]


def test_routing_rules() -> None:
    base = {"context_requests": 0}
    assert after_detective({**base, "llm_verdict": {"route": "context"}}) == "fetch_context"
    assert after_detective({"context_requests": 2, "llm_verdict": {"route": "context"}}) == "gate"
    assert after_detective({**base, "llm_verdict": {"route": "gate"}}) == "gate"
    assert after_detective({**base, "llm_verdict": {"route": "human"}}) == "human"
    assert after_detective({**base, "llm_verdict": {}}) == "human"  # no verdict at all: a person decides


def test_fresh_state_defaults_to_a_human_decision() -> None:
    s = start_state()
    assert s["decision"] == "human" and s["context_requests"] == 0 and s["events"] == SAMPLE.events
    assert s["sigma_hint"]["verified"] is False and s["sigma_hint"]["techniques"] == ["T1003.001"]
    assert all(isinstance(NormalizedEvent.model_validate({**e, "raw": "<Event/>"}), NormalizedEvent) for e in s["events"])
