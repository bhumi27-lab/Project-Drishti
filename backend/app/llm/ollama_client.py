"""OllamaProvider: the local default (Llama 3.2 3B), over Ollama's /api/chat.

Nothing leaves the machine. ``format`` asks Ollama for JSON (or for a given JSON
schema, Ollama 0.5+), which makes a small model much more likely to answer in shape;
the caller still validates the text.
"""

import time
from collections.abc import Callable
from typing import Any

import httpx

from app.llm.provider import LLMError, LLMHealth, LLMReply, LLMUnavailable, send_with_retry

START_HINT = "start it with: docker compose --profile local-llm up -d"


class OllamaProvider:
    name = "ollama"

    def __init__(self, host: str, model: str, *, timeout: float = 120.0, max_retries: int = 2,
                 transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] = time.sleep) -> None:
        self.host = host.rstrip("/")
        self.model = model
        self.max_retries = max_retries
        self._sleep = sleep
        # A 3B model on a laptop CPU can take a while, more so on the first call (model load).
        self._client = httpx.Client(base_url=self.host, timeout=httpx.Timeout(timeout, connect=5.0), transport=transport)

    @classmethod
    def from_settings(cls, s: Any) -> "OllamaProvider":
        return cls(s.OLLAMA_HOST, s.OLLAMA_MODEL, timeout=s.LLM_TIMEOUT_SECONDS, max_retries=s.LLM_MAX_RETRIES)

    def __repr__(self) -> str:
        return f"OllamaProvider(host={self.host!r}, model={self.model!r})"

    def _pull_hint(self) -> str:
        return f"model {self.model} is not pulled; run: docker compose exec ollama ollama pull {self.model}"

    def generate_json(self, system: str, user: str, *, schema: dict[str, Any] | None = None,
                      temperature: float = 0.1, max_tokens: int = 1024) -> LLMReply:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "format": schema if schema is not None else "json",
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        started = time.perf_counter()
        try:
            response, attempts = send_with_retry(
                lambda: self._client.post("/api/chat", json=body),
                what=f"Ollama at {self.host}", max_retries=self.max_retries, sleep=self._sleep,
            )
        except LLMUnavailable as exc:
            raise LLMUnavailable(f"Ollama is not running at {self.host}; {START_HINT}") from exc
        if response.status_code == 404:
            raise LLMUnavailable(self._pull_hint())
        if response.status_code != 200:
            raise LLMError(f"Ollama answered {response.status_code}: {response.text[:200]}")
        content = (response.json().get("message") or {}).get("content")
        if not isinstance(content, str):
            raise LLMError("Ollama returned no message content")
        return LLMReply(text=content, provider=self.name, model=self.model,
                        latency_ms=round((time.perf_counter() - started) * 1000), attempts=attempts)

    def health(self) -> LLMHealth:
        def result(ok: bool, detail: str) -> LLMHealth:
            return LLMHealth(provider=self.name, model=self.model, ok=ok, detail=detail)

        try:
            response = self._client.get("/api/tags", timeout=5.0)
        except httpx.ConnectError:
            return result(False, f"Ollama is not running at {self.host}; {START_HINT}")
        except httpx.TimeoutException:
            return result(False, f"Ollama at {self.host} did not answer within 5 s")
        if response.status_code != 200:
            return result(False, f"Ollama at {self.host} answered {response.status_code}")
        names = {m.get("name", "") for m in response.json().get("models", [])}
        wanted = {self.model, f"{self.model}:latest"} if ":" not in self.model else {self.model}
        if not names & wanted:
            return result(False, self._pull_hint())
        return result(True, f"Ollama is running at {self.host} with {self.model}")
