"""End to end on replay data: each section 8 scenario from the Sysmon slice to its final route. Fake LLM only, no network.

Each slice is replayed through the real Watcher (Sigma rules, fallback checks, the trained
Isolation Forest) into the automatic-investigation queue, and every alert it raises is run
through the full graph: watch, Detective (the scenario "analyst" from test_detective_scenarios,
with its context requests), Confidence Gate on the default config, simulated Bouncer.

MITRE matches are the ones the real ChromaDB store returns for each alert's evidence, recorded
here so the test needs no store; ``test_the_recorded_matches_are_what_the_store_returns``
checks them against the live store whenever it is running.

What actually happens with the default thresholds (0.80 / 0.40) and weights: every alert goes
to a person. The plan hoped for T1003.001 auto and T1033 dismiss; the scores and reasons are
pinned below, and the two "what it takes" tests show the auto and dismiss paths working on the
same replay data with a surer verdict.
"""

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select

from app.agents.bouncer import respond
from app.agents.confidence_gate import decide
from app.agents.detective import Detective, HealthCheck, detective_node
from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest, fetch_context, watch
from app.db.investigation_models import Action, Investigation
from app.db.live_models import Alert
from app.db.session import SessionLocal
from app.orchestration.graph import build_graph
from app.rag.retriever import MitreMatch, Retrieval
from app.schemas.approval import Review
from app.services.event_pipeline import REPLAY_DIR, load_anomaly_model
from app.services.incident_service import IncidentService
from app.services.investigation_queue import InvestigationQueue
from app.services.replay_service import ReplayRun, ReplayService
from app.services.sample_alerts import SCENARIOS
from tests.fakes import FakeProvider
from tests.test_detective_scenarios import KNOWN, analyst, data_of
from tests.test_retriever import _real_store_ready
from tests.test_stage_events import RecordingHub

# What the real store returns (MiniLM, ATT&CK v20.1) for each alert a slice raises: scenario -> hinted technique -> matches.
RECORDED: dict[str, dict[str, list[tuple[str, str, float]]]] = {
    "T1003.001": {"T1003.001": [("T1003.001", "both", 0.6656), ("T1055.009", "semantic", 0.5714), ("T1055.002", "semantic", 0.531)]},
    "T1021.002": {"T1021.002": [("T1021.002", "hint", 0.2378), ("T1569.002", "semantic", 0.5153), ("T1218.003", "semantic", 0.473),
                                ("T1546.007", "semantic", 0.4612)]},
    "T1033": {"T1033": [("T1033", "hint", 0.3322), ("T1059.003", "semantic", 0.4841), ("T1134.002", "semantic", 0.4809),
                        ("T1134.004", "semantic", 0.4616)],
              "T1059": [("T1059", "hint", 0.2848), ("T1059.001", "semantic", 0.4952), ("T1546.007", "semantic", 0.4456),
                        ("T1218.004", "semantic", 0.4338)]},
    "T1053.005": {"T1053.005": [("T1053.005", "both", 0.545), ("T1547.001", "semantic", 0.5088), ("T1053.002", "semantic", 0.4951)],
                  "T1033": [("T1033", "hint", 0.329), ("T1134.002", "semantic", 0.4833), ("T1134.004", "semantic", 0.4833),
                            ("T1569.002", "semantic", 0.4812)],
                  "T1059": [("T1059", "hint", 0.327), ("T1059.001", "semantic", 0.569), ("T1546.013", "semantic", 0.5045),
                            ("T1218.004", "semantic", 0.5006)]},
    "T1055": {"T1055": [("T1055", "hint", 0.3544), ("T1055.003", "semantic", 0.5036), ("T1055.012", "semantic", 0.4757),
                        ("T1134.004", "semantic", 0.4558)],
              "T1003.001": [("T1003.001", "both", 0.5413), ("T1055.002", "semantic", 0.5053), ("T1055.015", "semantic", 0.491)]},
    "T1059": {"T1059": [("T1059", "hint", 0.1768), ("T1546.013", "semantic", 0.4597), ("T1059.001", "semantic", 0.4445),
                        ("T1546.007", "semantic", 0.4216)]},
}

# Where each alert ends on the default config: scenario -> correlation key -> (decision, confidence, planned action).
# The first key is the scenario's own alert; the others are other techniques the same slice also shows.
EXPECTED: dict[str, dict[str, tuple[str, float, str | None]]] = {
    "T1003.001": {"T1003": ("human", 0.7947, "isolate_host")},  # 0.005 short of 0.80 (sigma_precise profile)
    "T1021.002": {"T1021": ("human", 0.5653, None)},  # PsExec slice has no network event: no IP to block
    "T1033": {"T1033": ("human", 0.4574, None),  # benign, but IForest 0.59 and MITRE 0.48 keep it above 0.40
              "T1059": ("human", 0.7417, "kill_process")},  # the slice's PowerShell also trips the T1059 check
    "T1053.005": {"T1053": ("human", 0.5786, "kill_process"),
                  "T1033": ("human", 0.4832, None),
                  "T1059": ("human", 0.7663, "kill_process")},
    "T1055": {"T1055": ("human", 0.673, "isolate_host"),
              "T1003": ("human", 0.6981, "isolate_host")},  # the injector also opens LSASS (Sigma, medium)
    "T1059": {"T1059": ("human", 0.7299, "kill_process")},  # fallback check: default profile; best MITRE match is T1546.013
}


class RecordedRetriever:
    def __init__(self, scenario: str) -> None:
        self.scenario = scenario

    def retrieve(self, hints, events, k=None) -> Retrieval:
        (hint,) = hints
        matches = [MitreMatch(technique_id=t, name=KNOWN.get(t, t), full_name=KNOWN.get(t, t), tactics=[], tactic_names=[],
                              platforms=["Windows"], url=None, similarity=sim, source=src, excerpt=t)
                   for t, src, sim in RECORDED[self.scenario][hint]]
        hinted = [m for m in matches if m.source in ("hint", "both")]
        return Retrieval(query="evidence", hinted=hinted, semantic=[m for m in matches if m.source != "hint"], missing_hints=[])


@pytest.fixture
def saver(db_engine):
    from app.orchestration.checkpointer import close_checkpointer, open_checkpointer

    s = open_checkpointer()
    yield s
    close_checkpointer(s)


def surer(technique: str, confidence: float):
    """The scenario analyst, but surer about one technique (its first answer, not a context request)."""
    def respond_(system: str, user: str) -> dict:
        answer = analyst(system, user)
        if data_of(user)["sigma_hint"]["techniques"] == [technique] and not answer["needs_more_context"]:
            answer["confidence"] = confidence
        return answer
    return respond_


class Run:
    """One scenario replayed into the queue and investigated to the end."""

    def __init__(self, scenario: str, saver, sigma_rules, respond_=analyst, retriever=None) -> None:
        self.scenario = scenario
        self.hub = RecordingHub()
        provider = FakeProvider(respond=respond_)
        retriever = retriever or RecordedRetriever(scenario)
        graph = build_graph(watcher=watch, detective=detective_node(Detective(provider, KNOWN), retriever, HealthCheck(provider)),
                            fetch_context=fetch_context, gate=decide, bouncer=respond, checkpointer=saver)
        self.svc = IncidentService(SessionLocal, graph, self.hub)
        self.queue = InvestigationQueue(lambda: self.svc, delay_seconds=0.5)
        self.watcher = WatcherLite(SessionLocal, self.hub, sigma_rules, fallback_techniques_from_manifest(REPLAY_DIR),
                                   anomaly=load_anomaly_model(), on_alert=self.queue.on_alert)
        self.first = self.replay()  # queued while it plays; investigated once it is over, as a quiet alert would be
        self.queue.start()
        assert self.queue.wait_idle(120)
        self.queue.stop()

    def replay(self) -> ReplayRun:
        service = ReplayService(SessionLocal, self.hub, on_event=self.watcher.handle)

        async def play() -> ReplayRun:
            run = service.start_scenario(self.scenario, speed=100_000, min_duration=0)
            await run.task
            return run

        return asyncio.run(play())

    def incidents(self) -> dict[str, tuple[Investigation, Alert]]:
        """By the alert's correlation key."""
        with SessionLocal() as db:
            rows = db.execute(select(Investigation, Alert).join(Alert, Alert.id == Investigation.alert_id)).all()
            return {a.correlation_key: (i, a) for i, a in rows}

    def messages(self, incident: uuid.UUID) -> list[Any]:
        out = []
        for m in self.hub.sent:
            d = m["data"]
            if m["type"] == "stage_change" and d["incident_id"] == str(incident):
                out.append(d["to"])
            elif m["type"] in ("approval_needed", "incident_closed") and d["id"] == str(incident):
                out.append(m["type"])
        return out


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_each_scenario_from_replay_to_its_route(scenario: str, clean_db, saver, sigma_rules) -> None:
    run = Run(scenario, saver, sigma_rules)
    assert run.first.status == "done" and run.first.dropped == 0
    found = run.incidents()
    assert set(found) == set(EXPECTED[scenario])  # one investigation per correlated alert, never per event
    for key, (decision, confidence, action) in EXPECTED[scenario].items():
        rec, alert = found[key]
        b = rec.confidence_breakdown
        assert (rec.decision, rec.stage, rec.status) == (decision, "human", "open"), (key, b["reason"])
        assert rec.confidence == pytest.approx(confidence, abs=1e-4), (key, b["signals"])
        assert (rec.proposed_action or {}).get("type") == action
        assert b["missing_core"] == [] and not b["disagreement"]["flagged"]  # all evidence there; a plain score decision
        assert b["reason"].endswith("is between 0.40 and 0.80")
        assert run.messages(rec.id) == ["watcher", "detective", "gate", "human", "approval_needed"]

    # The scenario's own alert: section 8's expected technique, with the verdict the analyst gave
    rec, alert = found[scenario.split(".")[0]]
    verdict = rec.state["llm_verdict"]
    assert verdict["provider"] == "fake" and verdict["technique_id"] in (scenario, "T1059.001")
    # The Watcher node already brings the parent chains, so the analyst that asks for context on an alert
    # alone (test_detective_scenarios) has what it needs here at once.
    assert rec.state["context_requests"] == 0 and rec.state["related_events"]

    # The person decides; the incident ends
    review = "reject" if not verdict["is_malicious"] else "approve"
    run.svc.resume(rec.id, Review(decision=review, analyst="asha"))
    done = run.svc.get(rec.id)
    assert done.stage == "closed" and done.status == ("rejected" if review == "reject" else "approved")
    with SessionLocal() as db:
        actions = list(db.scalars(select(Action).where(Action.investigation_id == rec.id)))
    if review == "approve" and rec.proposed_action:
        assert [(a.type, a.mode, a.executed_by, a.success) for a in actions] == [(rec.proposed_action["type"], "simulated", "analyst", True)]
    else:
        assert actions == []
    assert run.messages(rec.id)[5:] == (["bouncer", "closed", "incident_closed"] if review == "approve" else ["closed", "incident_closed"])


def test_what_it_takes_for_t1003_001_to_be_handled_alone(clean_db, saver, sigma_rules) -> None:
    """With the LLM 0.95 sure instead of 0.93, T1003.001 crosses 0.80: isolated with no person, and the replay honours it."""
    run = Run("T1003.001", saver, sigma_rules, respond_=surer("T1003.001", 0.95))
    rec, alert = run.incidents()["T1003"]
    assert (rec.decision, rec.status, rec.stage) == ("auto", "blocked", "closed")
    assert rec.confidence == pytest.approx(0.8014, abs=1e-4)
    assert rec.proposed_action["type"] == "isolate_host" and rec.proposed_action["target"] == alert.host
    assert run.messages(rec.id) == ["watcher", "detective", "gate", "bouncer", "closed", "incident_closed"]
    again = run.replay()  # the same attack again: the host is isolated, nothing from it gets in
    assert again.played == 0 and again.dropped == again.total > 0


def test_what_it_takes_for_t1033_to_be_dismissed(clean_db, saver, sigma_rules) -> None:
    """Benign at 0.90 dismisses it (0.39). Surer still (0.95) and the disagreement guard sends it to a person."""
    run = Run("T1033", saver, sigma_rules, respond_=surer("T1033", 0.90))
    rec, _ = run.incidents()["T1033"]
    assert (rec.decision, rec.status, rec.stage) == ("dismiss", "dismissed", "closed")
    assert rec.confidence == pytest.approx(0.3908, abs=1e-4)
    assert run.messages(rec.id)[-2:] == ["closed", "incident_closed"]


def test_too_sure_a_benign_verdict_meets_the_disagreement_guard(clean_db, saver, sigma_rules) -> None:
    run = Run("T1033", saver, sigma_rules, respond_=surer("T1033", 0.95))
    rec, _ = run.incidents()["T1033"]
    d = rec.confidence_breakdown["disagreement"]
    assert rec.decision == "human" and d["flagged"] and (d["high"], d["low"]) == ("anomaly", "llm")  # IForest 0.59 vs llm 0.05


@pytest.mark.skipif(not _real_store_ready(), reason="needs ChromaDB with the ingested techniques and the cached MiniLM model")
@pytest.mark.parametrize("scenario", SCENARIOS)
def test_the_recorded_matches_are_what_the_store_returns(scenario: str, clean_db, saver, sigma_rules) -> None:
    from app.rag.retriever import get_retriever

    class Checked:
        def retrieve(self, hints, events, k=None) -> Retrieval:
            real = get_retriever().retrieve(hints, events, k)
            got = [(m.technique_id, m.source, m.similarity) for m in real.matches]
            assert got == [(t, s, pytest.approx(v, abs=1e-3)) for t, s, v in RECORDED[scenario][hints[0]]]
            return real

    run = Run(scenario, saver, sigma_rules, retriever=Checked())
    assert {key: rec.decision for key, (rec, _) in run.incidents().items()} == {k: v[0] for k, v in EXPECTED[scenario].items()}
