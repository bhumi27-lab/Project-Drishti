"""One interface for the LLM, two implementations (docs/PROJECT_PLAN.md section 3).

The Detective and ``/health/llm`` only see ``LLMProvider``: ``generate_json(system, user)``
returns the model's raw text (validated by the caller, the same way for every provider)
and ``health()`` says plainly whether the provider can answer.

Shared here: errors, retry with exponential backoff for transient failures (timeouts,
429, 5xx), and a sliding-window rate limiter (the NVIDIA free tier allows about 40
requests a minute).
"""

import logging
import random
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any, Protocol

import httpx
from pydantic import BaseModel

log = logging.getLogger(__name__)

RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_RETRY_AFTER_SECONDS = 60.0


class LLMError(RuntimeError):
    """The provider failed to answer (after retries)."""


class LLMUnavailable(LLMError):
    """Not configured or not reachable: Ollama not running, model not pulled, API key missing or rejected."""


class LLMReply(BaseModel):
    text: str  # raw model output; never trusted until validated
    provider: str
    model: str
    latency_ms: int
    attempts: int


class LLMHealth(BaseModel):
    provider: str
    model: str
    ok: bool
    detail: str  # one line a person can act on


class LLMProvider(Protocol):
    name: str
    model: str

    def generate_json(self, system: str, user: str, *, schema: dict[str, Any] | None = None,
                      temperature: float = 0.1, max_tokens: int = 1024) -> LLMReply: ...

    def health(self) -> LLMHealth: ...


class RateLimiter:
    """At most ``max_calls`` per ``period`` seconds (sliding window); ``acquire`` waits for a free slot."""

    def __init__(self, max_calls: int, period: float = 60.0, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if max_calls < 1:
            raise ValueError("max_calls must be at least 1")
        self.max_calls, self.period = max_calls, period
        self._clock, self._sleep = clock, sleep
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> float:
        """Take a slot; returns how long it waited."""
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                while self._calls and now - self._calls[0] >= self.period:
                    self._calls.popleft()
                if len(self._calls) < self.max_calls:
                    self._calls.append(now)
                    return waited
                wait = self.period - (now - self._calls[0])
            log.info("LLM rate limit: waiting %.1f s for a free slot", wait)
            self._sleep(wait)
            waited += wait


def backoff_delay(attempt: int, base: float = 1.0, cap: float = 20.0, rand: Callable[[], float] = random.random) -> float:
    """Exponential backoff with jitter: about 1, 2, 4 ... seconds (attempt counts from 1)."""
    return min(cap, base * 2 ** (attempt - 1)) * (0.75 + 0.5 * rand())


def retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after")
    try:
        return min(MAX_RETRY_AFTER_SECONDS, max(0.0, float(value))) if value else None
    except ValueError:
        return None


def send_with_retry(
    send: Callable[[], httpx.Response],
    *,
    what: str,
    max_retries: int,
    sleep: Callable[[float], None] = time.sleep,
    rand: Callable[[], float] = random.random,
    before_attempt: Callable[[], Any] | None = None,
) -> tuple[httpx.Response, int]:
    """Call ``send`` until it gives a non-transient answer. Returns (response, attempts).

    Retries timeouts, 429 (honouring Retry-After) and 5xx. Connection refused is not
    retried: the service is down, which ``LLMUnavailable`` reports at once.
    """
    attempt = 0
    while True:
        attempt += 1
        if before_attempt is not None:
            before_attempt()
        try:
            response = send()
        except httpx.ConnectError as exc:
            raise LLMUnavailable(f"cannot connect to {what}") from exc
        except httpx.TimeoutException as exc:
            if attempt > max_retries:
                raise LLMError(f"{what} timed out after {attempt} attempt(s)") from exc
            delay = backoff_delay(attempt, rand=rand)
            log.warning("%s timed out (attempt %d); retrying in %.1f s", what, attempt, delay)
            sleep(delay)
            continue
        if response.status_code in RETRY_STATUS and attempt <= max_retries:
            delay = retry_after(response) if response.status_code == 429 else None
            delay = delay if delay is not None else backoff_delay(attempt, rand=rand)
            log.warning("%s answered %d (attempt %d); retrying in %.1f s", what, response.status_code, attempt, delay)
            sleep(delay)
            continue
        return response, attempt


def get_provider(settings: Any = None) -> LLMProvider:
    """The provider chosen by ``LLM_PROVIDER`` (ollama by default)."""
    from app.core.config import get_settings

    s = settings or get_settings()
    if s.LLM_PROVIDER == "nemotron":
        from app.llm.nemotron_client import NemotronProvider

        return NemotronProvider.from_settings(s)
    from app.llm.ollama_client import OllamaProvider

    return OllamaProvider.from_settings(s)
