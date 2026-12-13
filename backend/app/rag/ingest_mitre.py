"""Load the live MITRE ATT&CK techniques (``data/mitre/techniques.json``) into ChromaDB.

Each technique is one document: id, full name, tactics, platforms and the description
without citation markers or Markdown links. Re-runs are idempotent: documents are keyed
by technique id, only new or changed ones are embedded again (a hash of the text is kept
in the metadata), and techniques no longer in the release are deleted.
"""

import hashlib
import re
from collections.abc import Sequence

from chromadb.api.models.Collection import Collection
from pydantic import BaseModel

from app.rag.embeddings import Embedder
from app.rag.mitre_data import Release, Technique

BATCH = 64
_CITATION = re.compile(r"\s*\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_TAG = re.compile(r"</?[a-zA-Z][^>]*>")


def clean_description(text: str) -> str:
    text = _CITATION.sub("", text)
    text = _MD_LINK.sub(r"\1", text)
    text = _TAG.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def document_text(t: Technique) -> str:
    """What gets embedded. The header comes first: MiniLM reads only the first 256 word pieces."""
    return (
        f"{t.id} {t.full_name}\n"
        f"Tactics: {', '.join(t.tactic_names)}. Platforms: {', '.join(t.platforms)}.\n"
        f"{clean_description(t.description)}"
    )


def metadata(t: Technique, attack_version: str, doc_hash: str) -> dict[str, str | bool]:
    return {
        "technique_id": t.id,
        "name": t.name,
        "full_name": t.full_name,
        "tactics": ",".join(t.tactics),  # Chroma metadata values are scalars
        "tactic_names": ", ".join(t.tactic_names),
        "platforms": ", ".join(t.platforms),
        "is_subtechnique": t.is_subtechnique,
        "parent_id": t.parent_id or "",
        "url": t.url or "",
        "attack_version": attack_version,
        "doc_hash": doc_hash,
    }


class IngestReport(BaseModel):
    collection: str
    attack_version: str
    embed_provider: str
    embed_model: str
    stored: int  # documents in the collection afterwards
    added: int
    updated: int
    unchanged: int
    removed: int


def _hash(text: str, embedder: Embedder) -> str:
    return hashlib.sha256(f"{embedder.provider}|{embedder.model}|{text}".encode()).hexdigest()


def _batches(items: Sequence[Technique], size: int) -> list[Sequence[Technique]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def ingest(release: Release, collection: Collection, embedder: Embedder, batch: int = BATCH) -> IngestReport:
    """Make the collection hold exactly this release's techniques."""
    existing = collection.get(include=["metadatas"])
    old_hash = {i: (m or {}).get("doc_hash") for i, m in zip(existing["ids"], existing["metadatas"] or [], strict=False)}

    texts = {t.id: document_text(t) for t in release.techniques}
    hashes = {tid: _hash(text, embedder) for tid, text in texts.items()}
    todo = [t for t in release.techniques if old_hash.get(t.id) != hashes[t.id]]
    for chunk in _batches(todo, batch):
        docs = [texts[t.id] for t in chunk]
        collection.upsert(
            ids=[t.id for t in chunk],
            documents=docs,
            embeddings=embedder.embed_documents(docs),  # type: ignore[arg-type]
            metadatas=[metadata(t, release.attack_version, hashes[t.id]) for t in chunk],  # type: ignore[arg-type]
        )
    stale = sorted(set(old_hash) - set(texts))
    if stale:
        collection.delete(ids=stale)
    collection.modify(metadata={**(collection.metadata or {}), "attack_version": release.attack_version})

    added = sum(1 for t in todo if t.id not in old_hash)
    return IngestReport(
        collection=collection.name,
        attack_version=release.attack_version,
        embed_provider=embedder.provider,
        embed_model=embedder.model,
        stored=collection.count(),
        added=added,
        updated=len(todo) - added,
        unchanged=len(release.techniques) - len(todo),
        removed=len(stale),
    )
