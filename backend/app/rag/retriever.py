"""MITRE ATT&CK retrieval for the Detective: the hinted techniques, plus a semantic top-k.

1. Direct lookup of the alert's ``mitre_hints`` (technique ids from the Sigma tags).
2. Semantic top-k over all techniques, from a query built only from the evidence
   (event type, process, parent, command line, target), never from the rule's title or
   technique, so "the evidence looks like technique X" stays an independent check on the hint.

Every match carries the cosine similarity (0-1) between that query and the technique,
the hinted ones too, so the Detective and the Gate can see how well the hint fits.
"""

import math
from collections.abc import Sequence
from typing import Any, Literal

from chromadb.api.models.Collection import Collection
from pydantic import BaseModel

from app.rag.embeddings import Embedder

TOP_K = 3
MAX_EVENTS_IN_QUERY = 3
MAX_COMMAND_CHARS = 300
EXCERPT_CHARS = 600

EVENT_TYPES = {
    1: "process creation",
    3: "network connection",
    5: "process terminated",
    7: "image (DLL) loaded",
    8: "remote thread created in another process (CreateRemoteThread)",
    10: "process accessed another process's memory",
    11: "file created",
    12: "registry key created or deleted",
    13: "registry value set",
    17: "named pipe created",
    18: "named pipe connected",
    22: "DNS query",
    23: "file deleted",
}


class MitreMatch(BaseModel):
    technique_id: str
    name: str
    full_name: str
    tactics: list[str]
    tactic_names: list[str]
    platforms: list[str]
    url: str | None
    similarity: float  # cosine similarity to the evidence query, 0-1
    source: Literal["hint", "semantic", "both"]
    excerpt: str  # start of the stored document (header + description), for the prompt


class Retrieval(BaseModel):
    query: str
    hinted: list[MitreMatch]  # the alert's mitre_hints, in hint order
    semantic: list[MitreMatch]  # top-k by similarity
    missing_hints: list[str]  # hinted ids not in the store (revoked / unknown)

    @property
    def matches(self) -> list[MitreMatch]:
        """Hinted first, then semantic ones not already hinted (``IncidentState.mitre_matches``)."""
        seen = {m.technique_id for m in self.hinted}
        return [*self.hinted, *(m for m in self.semantic if m.technique_id not in seen)]

    @property
    def top_similarity(self) -> float:
        return max((m.similarity for m in self.matches), default=0.0)


def _base(name: str | None) -> str | None:
    return name.replace("/", "\\").rsplit("\\", 1)[-1] if name else None


def evidence_query(events: Sequence[dict[str, Any]], max_events: int = MAX_EVENTS_IN_QUERY) -> str:
    """Plain-language description of up to ``max_events`` distinct events (dicts shaped like LogOut / ContextEvent).

    Uses only what the events show; rule names and technique labels are left out on purpose.
    """
    lines: list[str] = []
    seen: set[tuple] = set()
    for e in events:
        parsed = e.get("parsed") or {}
        target = e.get("target") or parsed.get("TargetImage") or parsed.get("TargetFilename") or parsed.get("TargetObject")
        cmd = (e.get("command_line") or "")[:MAX_COMMAND_CHARS]
        key = (e.get("event_id"), _base(e.get("process")), _base(e.get("parent_process")), cmd, _base(target))
        if key in seen:
            continue
        seen.add(key)
        parts = [EVENT_TYPES.get(e.get("event_id"), f"Sysmon event {e.get('event_id')}").capitalize()]
        if e.get("process"):
            parts.append(f"process {_base(e['process'])}")
        if e.get("parent_process"):
            parts.append(f"started by {_base(e['parent_process'])}")
        if target:
            parts.append(f"target {_base(target)}")
        if parsed.get("GrantedAccess"):
            parts.append(f"access {parsed['GrantedAccess']}")
        if e.get("dst_ip"):
            parts.append(f"to {e['dst_ip']}")
        if cmd:
            parts.append(f"command line: {cmd}")
        lines.append(", ".join(parts) + ".")
        if len(lines) == max_events:
            break
    return "\n".join(lines)


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return dot / norm if norm else 0.0


def _similarity(value: float) -> float:
    return round(min(1.0, max(0.0, value)), 4)


def _match(tid: str, meta: dict[str, Any], doc: str, similarity: float, source: str) -> MitreMatch:
    def split(v: str, sep: str) -> list[str]:
        return [x.strip() for x in v.split(sep) if x.strip()] if v else []

    return MitreMatch(
        technique_id=tid,
        name=meta.get("name", tid),
        full_name=meta.get("full_name", tid),
        tactics=split(meta.get("tactics", ""), ","),
        tactic_names=split(meta.get("tactic_names", ""), ","),
        platforms=split(meta.get("platforms", ""), ","),
        url=meta.get("url") or None,
        similarity=_similarity(similarity),
        source=source,  # type: ignore[arg-type]
        excerpt=doc[:EXCERPT_CHARS],
    )


class Retriever:
    def __init__(self, collection: Collection, embedder: Embedder, k: int = TOP_K) -> None:
        self._col = collection
        self._emb = embedder
        self.k = k

    def retrieve(self, hints: Sequence[str], events: Sequence[dict[str, Any]], k: int | None = None) -> Retrieval:
        query = evidence_query(events)
        k = k or self.k
        if not query:  # nothing to describe: hints only, with no similarity to measure
            query_vec = None
        else:
            query_vec = self._emb.embed_query(query)

        semantic: list[MitreMatch] = []
        if query_vec is not None:
            res = self._col.query(query_embeddings=[query_vec], n_results=k, include=["metadatas", "documents", "distances"])
            for tid, meta, doc, dist in zip(res["ids"][0], res["metadatas"][0], res["documents"][0], res["distances"][0], strict=True):
                semantic.append(_match(tid, dict(meta), doc, 1.0 - dist, "semantic"))  # cosine distance = 1 - similarity

        wanted = list(dict.fromkeys(h.upper() for h in hints))
        hinted: list[MitreMatch] = []
        missing: list[str] = []
        if wanted:
            got = self._col.get(ids=wanted, include=["metadatas", "documents", "embeddings"])
            found = {tid: (meta, doc, vec) for tid, meta, doc, vec in
                     zip(got["ids"], got["metadatas"], got["documents"], got["embeddings"], strict=True)}
            semantic_ids = {m.technique_id for m in semantic}
            for tid in wanted:
                if tid not in found:
                    missing.append(tid)
                    continue
                meta, doc, vec = found[tid]
                sim = _cosine(query_vec, vec) if query_vec is not None else 0.0
                hinted.append(_match(tid, dict(meta), doc, sim, "both" if tid in semantic_ids else "hint"))
            hinted_ids = {m.technique_id for m in hinted}
            semantic = [m.model_copy(update={"source": "both"}) if m.technique_id in hinted_ids else m for m in semantic]
        return Retrieval(query=query, hinted=hinted, semantic=semantic, missing_hints=missing)


def get_retriever() -> Retriever:
    """The app's retriever: the configured embedder and its collection on the ChromaDB server."""
    from app.rag.embeddings import get_embedder
    from app.rag.store import chroma_client, technique_collection

    embedder = get_embedder()
    return Retriever(technique_collection(chroma_client(), embedder.provider, embedder.model), embedder)
