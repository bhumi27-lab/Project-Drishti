"""MITRE techniques into ChromaDB: document text, idempotent re-runs, embedders (no network, no model download)."""

import hashlib
import json
import uuid

import chromadb
import httpx
import pytest
from chromadb.config import Settings as ChromaSettings

from app.core.config import Settings
from app.rag.embeddings import LocalMiniLM, OllamaEmbedder, get_embedder
from app.rag.ingest_mitre import clean_description, document_text, ingest
from app.rag.mitre_data import Release, Technique
from app.rag.store import chroma_client, collection_name, technique_collection


class FakeEmbedder:
    """Deterministic 16-dim vectors from a hash; counts what it embedded."""

    provider = "fake"
    model = "hash-16"

    def __init__(self) -> None:
        self.embedded: list[str] = []

    def _vec(self, text: str) -> list[float]:
        digest = hashlib.sha256(text.encode()).digest()
        return [b / 255 + 0.01 for b in digest[:16]]

    def embed_documents(self, texts):
        self.embedded += list(texts)
        return [self._vec(t) for t in texts]

    def embed_query(self, text):
        return self._vec(text)


def tech(tid: str, name: str, desc: str = "Does things.", tactics=("execution",)) -> Technique:
    parent = tid.split(".")[0] if "." in tid else None
    return Technique(id=tid, name=name, full_name=f"Parent: {name}" if parent else name, is_subtechnique=bool(parent),
                     parent_id=parent, tactics=list(tactics), tactic_names=[t.replace("-", " ").title() for t in tactics],
                     platforms=["Windows", "Linux"], description=desc, url=f"https://attack.mitre.org/techniques/{tid}",
                     stix_id=f"attack-pattern--{tid}", modified=None)


RELEASE = Release(attack_version="99.1", spec_version="2.1", modified=None, techniques=[
    tech("T1003", "OS Credential Dumping", tactics=("credential-access",)),
    tech("T1003.001", "LSASS Memory", "Dump [LSASS](https://attack.mitre.org/software/S0002) memory.(Citation: X)",
         tactics=("credential-access",)),
    tech("T1059", "Command and Scripting Interpreter"),
])


@pytest.fixture
def collection():
    client = chromadb.EphemeralClient(settings=ChromaSettings(anonymized_telemetry=False))
    col = technique_collection(client, "fake", f"hash-16-{uuid.uuid4().hex[:8]}")
    yield col
    client.delete_collection(col.name)


def test_description_is_cleaned_and_the_header_comes_first() -> None:
    assert clean_description("Uses <code>rundll32</code> and [Mimikatz](https://x/S0002).(Citation: A B)  Done.") == \
        "Uses rundll32 and Mimikatz. Done."
    text = document_text(RELEASE.techniques[1])
    assert text.splitlines()[:2] == ["T1003.001 Parent: LSASS Memory", "Tactics: Credential Access. Platforms: Windows, Linux."]
    assert text.endswith("Dump LSASS memory.") and "Citation" not in text and "https" not in text


def test_first_run_stores_every_technique(collection) -> None:
    emb = FakeEmbedder()
    report = ingest(RELEASE, collection, emb)
    assert (report.stored, report.added, report.updated, report.unchanged, report.removed) == (3, 3, 0, 0, 0)
    assert report.attack_version == "99.1" and report.collection == collection.name
    got = collection.get(ids=["T1003.001"], include=["metadatas", "documents"])
    meta = got["metadatas"][0]
    assert meta["full_name"] == "Parent: LSASS Memory" and meta["tactics"] == "credential-access"
    assert meta["parent_id"] == "T1003" and meta["is_subtechnique"] is True and meta["attack_version"] == "99.1"
    assert got["documents"][0].startswith("T1003.001 ")
    assert collection.metadata["attack_version"] == "99.1" and collection.metadata["embed_provider"] == "fake"


def test_a_rerun_embeds_nothing(collection) -> None:
    ingest(RELEASE, collection, FakeEmbedder())
    again = FakeEmbedder()
    report = ingest(RELEASE, collection, again)
    assert (report.stored, report.added, report.updated, report.unchanged, report.removed) == (3, 0, 0, 3, 0)
    assert again.embedded == []


def test_a_new_release_updates_adds_and_removes(collection) -> None:
    ingest(RELEASE, collection, FakeEmbedder())
    newer = Release(attack_version="99.2", spec_version="2.1", modified=None, techniques=[
        RELEASE.techniques[0],  # unchanged
        tech("T1003.001", "LSASS Memory", "Reworded description."),  # changed
        tech("T1105", "Ingress Tool Transfer"),  # new; T1059 is gone (revoked)
    ])
    emb = FakeEmbedder()
    report = ingest(newer, collection, emb)
    assert (report.stored, report.added, report.updated, report.unchanged, report.removed) == (3, 1, 1, 1, 1)
    assert sorted(collection.get()["ids"]) == ["T1003", "T1003.001", "T1105"]
    assert len(emb.embedded) == 2
    # unchanged documents keep their old metadata, so the version is checked on the changed one
    assert collection.get(ids=["T1105"])["metadatas"][0]["attack_version"] == "99.2"
    assert collection.metadata["attack_version"] == "99.2"


def test_batches_are_used(collection) -> None:
    many = Release(attack_version="1", spec_version=None, modified=None,
                   techniques=[tech(f"T{1000 + i}", f"T{i}") for i in range(10)])
    assert ingest(many, collection, FakeEmbedder(), batch=3).stored == 10


def test_collection_names_per_model() -> None:
    assert collection_name("local", "all-MiniLM-L6-v2") == "mitre_attack_local_all-minilm-l6-v2"
    assert collection_name("ollama", "nomic-embed-text:latest") == "mitre_attack_ollama_nomic-embed-text-latest"
    assert collection_name("local", "a") != collection_name("ollama", "a")


def test_chroma_not_running_is_reported_clearly() -> None:
    s = Settings(POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", CHROMA_HOST="127.0.0.1", CHROMA_PORT=1)
    with pytest.raises(RuntimeError, match="docker compose up -d chromadb"):
        chroma_client(s)


# --- embedders -----------------------------------------------------------------------------------


def test_local_only_knows_minilm() -> None:
    with pytest.raises(ValueError, match="EMBED_PROVIDER=ollama"):
        LocalMiniLM("nomic-embed-text")


def ollama(handler) -> OllamaEmbedder:
    return OllamaEmbedder("nomic-embed-text", "http://ollama.test", transport=httpx.MockTransport(handler))


def test_ollama_embedder_adds_nomic_task_prefixes() -> None:
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body)
        return httpx.Response(200, json={"embeddings": [[0.1, 0.2] for _ in body["input"]]})

    emb = ollama(handler)
    assert emb.embed_documents(["a", "b"]) == [[0.1, 0.2], [0.1, 0.2]]
    assert emb.embed_query("q") == [0.1, 0.2]
    assert seen[0] == {"model": "nomic-embed-text", "input": ["search_document: a", "search_document: b"]}
    assert seen[1]["input"] == ["search_query: q"]


def test_ollama_embedder_errors_are_clear() -> None:
    def missing(request):
        return httpx.Response(404, json={"error": "model not found"})

    with pytest.raises(RuntimeError, match="ollama pull nomic-embed-text"):
        ollama(missing).embed_query("q")

    def down(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(RuntimeError, match="Ollama is not running"):
        ollama(down).embed_query("q")


def test_settings_choose_the_embedder() -> None:
    s = Settings(POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", EMBED_PROVIDER="ollama", EMBED_MODEL="nomic-embed-text")
    emb = get_embedder(s)
    assert isinstance(emb, OllamaEmbedder) and emb.model == "nomic-embed-text"
