"""The ChromaDB collection that holds MITRE ATT&CK techniques.

One collection per embedding model (vectors from two models must never be compared),
cosine distance. Embeddings are computed by ``rag.embeddings`` and passed in, so the
collection itself has no embedding function.
"""

import re

import chromadb
from chromadb.api import ClientAPI
from chromadb.api.models.Collection import Collection
from chromadb.config import Settings as ChromaSettings

from app.core.config import Settings, get_settings

COLLECTION_PREFIX = "mitre_attack"


def collection_name(provider: str, model: str) -> str:
    """e.g. ``mitre_attack_local_all-minilm-l6-v2`` (Chroma allows [a-z0-9._-])."""
    slug = re.sub(r"[^a-z0-9._-]+", "-", f"{provider}_{model}".lower()).strip("-._")
    return f"{COLLECTION_PREFIX}_{slug}"


def chroma_client(settings: Settings | None = None) -> ClientAPI:
    """The ChromaDB server from docker compose (CHROMA_HOST / CHROMA_PORT). No telemetry."""
    s = settings or get_settings()
    try:
        return chromadb.HttpClient(host=s.CHROMA_HOST, port=s.CHROMA_PORT, settings=ChromaSettings(anonymized_telemetry=False))
    except ValueError as exc:  # chromadb raises ValueError("Could not connect to a Chroma server...")
        raise RuntimeError(
            f"ChromaDB is not reachable at {s.CHROMA_HOST}:{s.CHROMA_PORT}; start it with `docker compose up -d chromadb`"
        ) from exc


def technique_collection(client: ClientAPI, provider: str, model: str) -> Collection:
    return client.get_or_create_collection(
        collection_name(provider, model),
        configuration={"hnsw": {"space": "cosine"}},
        embedding_function=None,
        metadata={"source": "MITRE ATT&CK Enterprise", "embed_provider": provider, "embed_model": model},
    )
