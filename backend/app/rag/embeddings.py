"""Text embeddings for the MITRE ATT&CK store, chosen by ``EMBED_PROVIDER`` / ``EMBED_MODEL``.

- ``local``: all-MiniLM-L6-v2 on the CPU through ChromaDB's built-in ONNX function (the
  model, ~80 MB, is downloaded once into ~/.cache/chroma). No service, no PyTorch.
- ``ollama``: an Ollama embedding model (e.g. ``nomic-embed-text``) over ``/api/embed``.

Documents and queries are embedded separately because some models (nomic) expect a
task prefix on each.
"""

from collections.abc import Sequence
from typing import Protocol

import httpx

from app.core.config import Settings, get_settings

LOCAL_MODELS = {"all-MiniLM-L6-v2"}
# nomic-embed-text was trained with task prefixes; without them retrieval is noticeably worse.
_NOMIC_PREFIX = ("search_document: ", "search_query: ")


class Embedder(Protocol):
    provider: str
    model: str

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


class LocalMiniLM:
    """all-MiniLM-L6-v2 (384 dimensions; inputs are cut at 256 word pieces)."""

    provider = "local"

    def __init__(self, model: str = "all-MiniLM-L6-v2") -> None:
        if model not in LOCAL_MODELS:
            raise ValueError(f"EMBED_PROVIDER=local supports {sorted(LOCAL_MODELS)}, not {model!r}; use EMBED_PROVIDER=ollama for others")
        from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

        self.model = model
        self._fn = ONNXMiniLM_L6_V2()

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [[float(x) for x in v] for v in self._fn(list(texts))]

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]


class OllamaEmbedder:
    provider = "ollama"

    def __init__(self, model: str, host: str, timeout: float = 60.0, transport: httpx.BaseTransport | None = None) -> None:
        self.model = model
        self._client = httpx.Client(base_url=host.rstrip("/"), timeout=timeout, transport=transport)
        self._prefix = _NOMIC_PREFIX if model.startswith("nomic-embed") else ("", "")

    def _embed(self, texts: list[str]) -> list[list[float]]:
        try:
            r = self._client.post("/api/embed", json={"model": self.model, "input": texts})
        except httpx.ConnectError as exc:
            raise RuntimeError(f"Ollama is not running at {self._client.base_url} (needed for EMBED_PROVIDER=ollama)") from exc
        if r.status_code == 404:
            raise RuntimeError(f"Ollama has no model {self.model!r}; run: ollama pull {self.model}")
        r.raise_for_status()
        vectors = r.json().get("embeddings")
        if not isinstance(vectors, list) or len(vectors) != len(texts):
            raise RuntimeError("unexpected /api/embed response from Ollama")
        return vectors

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return self._embed([self._prefix[0] + t for t in texts])

    def embed_query(self, text: str) -> list[float]:
        return self._embed([self._prefix[1] + text])[0]


def get_embedder(settings: Settings | None = None) -> Embedder:
    s = settings or get_settings()
    if s.EMBED_PROVIDER == "ollama":
        return OllamaEmbedder(s.EMBED_MODEL, s.OLLAMA_HOST)
    return LocalMiniLM(s.EMBED_MODEL)
