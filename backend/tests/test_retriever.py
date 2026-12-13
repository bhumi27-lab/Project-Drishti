"""Retriever: hinted techniques + semantic top-k with cosine similarity (keyword embedder; the real store if present)."""

import math
import uuid
from pathlib import Path

import chromadb
import pytest
from chromadb.config import Settings as ChromaSettings

from app.rag.ingest_mitre import ingest
from app.rag.mitre_data import Release, Technique
from app.rag.retriever import MAX_COMMAND_CHARS, Retriever, evidence_query
from app.rag.store import technique_collection
from app.services.sample_alerts import SCENARIOS, sample_alert

VOCAB = ("lsass", "memory", "task", "schedule", "powershell", "thread", "whoami", "user", "share", "service")


class KeywordEmbedder:
    """Counts of a few words: enough to make 'more similar' mean something, with no model."""

    provider = "fake"
    model = "keywords"

    def _vec(self, text: str) -> list[float]:
        low = text.lower()
        return [float(low.count(w)) for w in VOCAB] + [0.1]  # the constant keeps every vector non-zero

    def embed_documents(self, texts):
        return [self._vec(t) for t in texts]

    def embed_query(self, text):
        return self._vec(text)


def tech(tid: str, name: str, desc: str) -> Technique:
    return Technique(id=tid, name=name, full_name=name, is_subtechnique="." in tid, parent_id=tid.split(".")[0] if "." in tid else None,
                     tactics=["x"], tactic_names=["X"], platforms=["Windows"], description=desc, url=None,
                     stix_id=f"attack-pattern--{tid}", modified=None)


RELEASE = Release(attack_version="1", spec_version=None, modified=None, techniques=[
    tech("T1003.001", "LSASS Memory", "Read lsass memory, lsass lsass."),
    tech("T1053.005", "Scheduled Task", "Create a scheduled task with schtasks task task."),
    tech("T1059.001", "PowerShell", "Run powershell powershell."),
    tech("T1055", "Process Injection", "Inject a thread into another process memory thread."),
    tech("T1033", "System Owner/User Discovery", "Find the user with whoami user."),
])

LSASS_EVENT = {"event_id": 10, "process": "C:\\Tools\\procdump.exe", "parsed": {"TargetImage": "C:\\Windows\\System32\\lsass.exe",
                                                                             "GrantedAccess": "0x1fffff"}}
TASK_EVENT = {"event_id": 1, "process": "C:\\Windows\\System32\\schtasks.exe", "parent_process": "C:\\Windows\\System32\\cmd.exe",
              "command_line": "schtasks /create /tn task /sc onlogon"}


@pytest.fixture(scope="module")
def retriever():
    client = chromadb.EphemeralClient(settings=ChromaSettings(anonymized_telemetry=False))
    emb = KeywordEmbedder()
    col = technique_collection(client, "fake", f"keywords-{uuid.uuid4().hex[:8]}")
    ingest(RELEASE, col, emb)
    yield Retriever(col, emb)
    client.delete_collection(col.name)


# --- the evidence query ----------------------------------------------------------------------------


def test_query_describes_the_evidence_only() -> None:
    q = evidence_query([LSASS_EVENT, TASK_EVENT])
    assert q.splitlines() == [
        "Process accessed another process's memory, process procdump.exe, target lsass.exe, access 0x1fffff.",
        "Process creation, process schtasks.exe, started by cmd.exe, command line: schtasks /create /tn task /sc onlogon.",
    ]
    # nothing from the rule or the hint, even if the event dict carries them
    tagged = {**TASK_EVENT, "rule_title": "Scheduled Task Creation", "technique_id": "T1053.005"}
    assert "T1053" not in evidence_query([tagged]) and "Creation Via" not in evidence_query([tagged])


def test_query_skips_repeats_caps_events_and_long_commands() -> None:
    assert evidence_query([TASK_EVENT, dict(TASK_EVENT), dict(TASK_EVENT)]).count("\n") == 0
    many = [{**TASK_EVENT, "command_line": f"schtasks /run /tn t{i}"} for i in range(10)]
    assert len(evidence_query(many).splitlines()) == 3
    long = {**TASK_EVENT, "command_line": "A" * 5000}
    assert evidence_query([long]).count("A") == MAX_COMMAND_CHARS
    assert evidence_query([]) == ""
    assert evidence_query([{"event_id": 999}]) == "Sysmon event 999."


# --- retrieval mechanics ---------------------------------------------------------------------------


def cos(a, b) -> float:
    return sum(x * y for x, y in zip(a, b)) / (math.dist(a, [0] * len(a)) * math.dist(b, [0] * len(b)))


def test_semantic_top_k_with_cosine_similarity(retriever) -> None:
    r = retriever.retrieve([], [LSASS_EVENT])
    assert [m.technique_id for m in r.semantic][:1] == ["T1003.001"] and len(r.semantic) == 3
    emb = KeywordEmbedder()
    expected = cos(emb.embed_query(r.query), emb.embed_documents([r.semantic[0].excerpt])[0])
    assert r.semantic[0].similarity == pytest.approx(expected, abs=1e-3)  # Chroma's 1 - cosine distance, rounded
    sims = [m.similarity for m in r.semantic]
    assert sims == sorted(sims, reverse=True) and all(0 <= s <= 1 for s in sims)
    assert r.semantic[0].full_name == "LSASS Memory" and r.semantic[0].platforms == ["Windows"]


def test_hints_are_looked_up_directly_and_scored_against_the_evidence(retriever) -> None:
    r = retriever.retrieve(["t1053.005", "T1033", "T9999"], [TASK_EVENT])
    assert [m.technique_id for m in r.hinted] == ["T1053.005", "T1033"]  # hint order, upper-cased
    assert r.missing_hints == ["T9999"]
    task, whoami = r.hinted
    assert task.source == "both" and whoami.source == "hint"  # the task hint is also the top semantic match
    assert task.similarity > whoami.similarity  # the evidence fits the task hint, not the whoami one
    assert r.semantic[0].technique_id == "T1053.005" and r.semantic[0].source == "both"
    assert [m.technique_id for m in r.matches][:2] == ["T1053.005", "T1033"]
    assert len({m.technique_id for m in r.matches}) == len(r.matches)  # no duplicates
    assert r.top_similarity == task.similarity


def test_no_evidence_means_hints_only(retriever) -> None:
    r = retriever.retrieve(["T1055"], [])
    assert r.query == "" and r.semantic == [] and [m.technique_id for m in r.hinted] == ["T1055"]
    assert r.hinted[0].similarity == 0.0


def test_k_can_be_changed(retriever) -> None:
    assert len(retriever.retrieve([], [LSASS_EVENT], k=5).semantic) == 5


# --- the six scenario alerts ---------------------------------------------------------------------


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_each_scenario_alert_has_hints_and_evidence(scenario: str) -> None:
    s = sample_alert(scenario)
    assert s.alert.scenario == scenario and s.alert.correlation_key == scenario.split(".")[0]
    assert scenario in s.alert.mitre_hints or scenario.split(".")[0] in s.alert.mitre_hints
    assert s.events and len(s.events) == s.alert.hit_count and evidence_query(s.events)
    assert sample_alert(scenario).alert == s.alert  # stable (fixed id)


def _real_store_ready() -> bool:
    if not (Path.home() / ".cache" / "chroma" / "onnx_models" / "all-MiniLM-L6-v2" / "onnx" / "model.onnx").exists():
        return False  # would download the model
    try:
        from app.rag.store import chroma_client, collection_name

        return chroma_client().get_collection(collection_name("local", "all-MiniLM-L6-v2")).count() > 500
    except Exception:
        return False


@pytest.mark.skipif(not _real_store_ready(), reason="needs ChromaDB with the ingested techniques and the cached MiniLM model")
def test_real_store_on_the_six_scenarios() -> None:
    from app.rag.retriever import get_retriever

    r = get_retriever()
    top1 = {}
    for scenario in SCENARIOS:
        s = sample_alert(scenario)
        res = r.retrieve(s.alert.mitre_hints, s.events)
        assert not res.missing_hints and res.hinted and len(res.semantic) == 3
        assert all(0 <= m.similarity <= 1 for m in res.matches)
        top1[scenario] = res.semantic[0].technique_id
    assert top1["T1003.001"] == "T1003.001" and top1["T1053.005"] == "T1053.005"  # the evidence alone finds these
    assert top1["T1055"].startswith("T1055.")  # the right family
