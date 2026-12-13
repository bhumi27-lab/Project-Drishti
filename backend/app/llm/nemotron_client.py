"""NemotronProvider: NVIDIA Nemotron over NVIDIA's OpenAI-compatible chat completions API.

Opt-in (``LLM_PROVIDER=nemotron``): alert text leaves the machine. The API key comes
from ``.env`` (``NVIDIA_API_KEY``) as a ``SecretStr`` and is only ever put into the
Authorization header: never into messages, logs, reprs or errors. A client-side limiter
keeps us under the free tier's ~40 requests a minute; a 429 is retried after Retry-After.
"""

import time
from collections.abc import Callable
from typing import Any

import httpx
from pydantic import SecretStr

from app.llm.provider import LLMError, LLMHealth, LLMReply, LLMUnavailable, RateLimiter, send_with_retry

NO_KEY = "NVIDIA_API_KEY is not set in .env (needed for LLM_PROVIDER=nemotron)"


class NemotronProvider:
    name = "nemotron"

    def __init__(self, api_key: SecretStr | None, model: str, base_url: str, *, timeout: float = 60.0,
                 max_retries: int = 2, requests_per_minute: int = 40, transport: httpx.BaseTransport | None = None,
                 sleep: Callable[[float], None] = time.sleep, limiter: RateLimiter | None = None) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.max_retries = max_retries
        self._key = api_key if api_key and api_key.get_secret_value().strip() else None
        self._sleep = sleep
        self._limiter = limiter or RateLimiter(requests_per_minute, 60.0, sleep=sleep)
        self._client = httpx.Client(base_url=self.base_url, timeout=httpx.Timeout(timeout, connect=10.0), transport=transport)

    @classmethod
    def from_settings(cls, s: Any) -> "NemotronProvider":
        return cls(s.NVIDIA_API_KEY, s.NVIDIA_MODEL, s.NVIDIA_BASE_URL, timeout=s.LLM_TIMEOUT_SECONDS,
                   max_retries=s.LLM_MAX_RETRIES, requests_per_minute=s.NVIDIA_RPM)

    def __repr__(self) -> str:  # no key, not even masked
        return f"NemotronProvider(base_url={self.base_url!r}, model={self.model!r}, key_set={self._key is not None})"

    def _headers(self) -> dict[str, str]:
        if self._key is None:
            raise LLMUnavailable(NO_KEY)
        return {"Authorization": f"Bearer {self._key.get_secret_value()}", "Accept": "application/json"}

    def generate_json(self, system: str, user: str, *, schema: dict[str, Any] | None = None,
                      temperature: float = 0.1, max_tokens: int = 1024) -> LLMReply:
        headers = self._headers()  # fails fast, before any request, when the key is missing
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        # No response_format: not every model behind this endpoint accepts it; the caller
        # validates the text and asks again once if it is not the expected JSON.
        started = time.perf_counter()
        try:
            response, attempts = send_with_retry(
                lambda: self._client.post("/chat/completions", json=body, headers=headers),
                what=f"the NVIDIA API at {self.base_url}", max_retries=self.max_retries, sleep=self._sleep,
                before_attempt=self._limiter.acquire,  # every attempt, retries too, counts against the quota
            )
        except LLMUnavailable as exc:
            raise LLMUnavailable(f"cannot reach the NVIDIA API at {self.base_url}") from exc
        if response.status_code in (401, 403):
            raise LLMUnavailable(f"the NVIDIA API rejected the key ({response.status_code}); check NVIDIA_API_KEY in .env")
        if response.status_code == 404:
            raise LLMUnavailable(f"the NVIDIA API does not offer model {self.model!r}; check NVIDIA_MODEL")
        if response.status_code == 429:
            raise LLMError("the NVIDIA API rate limit is still exceeded after retries (free tier: ~40 requests/min)")
        if response.status_code != 200:
            raise LLMError(f"the NVIDIA API answered {response.status_code}: {response.text[:200]}")
        try:
            message = response.json()["choices"][0]["message"]
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise LLMError("unexpected response shape from the NVIDIA API") from exc
        content = message.get("content")
        if not isinstance(content, str):
            raise LLMError("the NVIDIA API returned no message content")
        return LLMReply(text=content, provider=self.name, model=self.model,
                        latency_ms=round((time.perf_counter() - started) * 1000), attempts=attempts)

    def health(self) -> LLMHealth:
        """Key present, API reachable, key accepted, model offered. Lists models only: no chat quota used."""
        def result(ok: bool, detail: str) -> LLMHealth:
            return LLMHealth(provider=self.name, model=self.model, ok=ok, detail=detail)

        if self._key is None:
            return result(False, NO_KEY)
        try:
            response = self._client.get("/models", headers=self._headers(), timeout=10.0)
        except httpx.ConnectError:
            return result(False, f"cannot reach the NVIDIA API at {self.base_url}")
        except httpx.TimeoutException:
            return result(False, f"the NVIDIA API at {self.base_url} did not answer within 10 s")
        if response.status_code in (401, 403):
            return result(False, f"the NVIDIA API rejected the key ({response.status_code}); check NVIDIA_API_KEY in .env")
        if response.status_code != 200:
            return result(False, f"the NVIDIA API answered {response.status_code} when listing models")
        try:
            offered = {m.get("id") for m in response.json().get("data", [])}
        except ValueError:
            return result(False, "unexpected response from the NVIDIA API model list")
        if self.model not in offered:
            return result(False, f"the NVIDIA API does not list model {self.model!r}; check NVIDIA_MODEL")
        return result(True, f"NVIDIA API reachable, key accepted, {self.model} offered")
