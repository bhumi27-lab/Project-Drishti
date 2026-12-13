"""LLMProvider: Ollama and Nemotron over mocked HTTP (no network), retries, rate limit, health, key safety."""

import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.llm.nemotron_client import NemotronProvider
from app.llm.ollama_client import OllamaProvider
from app.llm.provider import LLMError, LLMUnavailable, RateLimiter, backoff_delay, get_provider

KEY = "nvapi-TEST-SECRET-do-not-leak-123"


class Recorder:
    """A MockTransport handler that answers from a script and keeps every request."""

    def __init__(self, *responses) -> None:
        self.responses = list(responses)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def ollama(handler, **kw) -> tuple[OllamaProvider, list[float]]:
    slept: list[float] = []
    return OllamaProvider("http://ollama.test", "llama3.2:3b", transport=httpx.MockTransport(handler), sleep=slept.append, **kw), slept


def nemotron(handler, key: str | None = KEY, **kw) -> tuple[NemotronProvider, list[float]]:
    slept: list[float] = []
    p = NemotronProvider(SecretStr(key) if key is not None else None, "nvidia/nemotron-test", "https://nvidia.test/v1",
                         transport=httpx.MockTransport(handler), sleep=slept.append, **kw)
    return p, slept


def chat_ok(content: str = '{"ok": true}') -> httpx.Response:
    return httpx.Response(200, json={"message": {"role": "assistant", "content": content}})


def completion_ok(content: str = '{"ok": true}') -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": content}}]})


# --- Ollama ------------------------------------------------------------------------------------


def test_ollama_sends_system_and_user_and_asks_for_json() -> None:
    rec = Recorder(chat_ok('{"a": 1}'))
    p, _ = ollama(rec)
    reply = p.generate_json("SYSTEM", "USER", temperature=0.0, max_tokens=300)
    assert (reply.text, reply.provider, reply.model, reply.attempts) == ('{"a": 1}', "ollama", "llama3.2:3b", 1)
    body = json.loads(rec.requests[0].content)
    assert rec.requests[0].url.path == "/api/chat"
    assert body["messages"] == [{"role": "system", "content": "SYSTEM"}, {"role": "user", "content": "USER"}]
    assert body["format"] == "json" and body["stream"] is False
    assert body["options"] == {"temperature": 0.0, "num_predict": 300}


def test_ollama_passes_a_json_schema_as_format() -> None:
    rec = Recorder(chat_ok())
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
    ollama(rec)[0].generate_json("s", "u", schema=schema)
    assert json.loads(rec.requests[0].content)["format"] == schema


def test_ollama_not_running_is_clear_and_not_retried() -> None:
    rec = Recorder(httpx.ConnectError("refused"))
    p, slept = ollama(rec)
    with pytest.raises(LLMUnavailable, match="not running at http://ollama.test.*--profile local-llm"):
        p.generate_json("s", "u")
    assert len(rec.requests) == 1 and slept == []


def test_ollama_model_not_pulled() -> None:
    p, _ = ollama(Recorder(httpx.Response(404, json={"error": "model 'llama3.2:3b' not found"})))
    with pytest.raises(LLMUnavailable, match="ollama pull llama3.2:3b"):
        p.generate_json("s", "u")


def test_transient_failures_are_retried_with_backoff() -> None:
    rec = Recorder(httpx.ReadTimeout("slow"), httpx.Response(503), chat_ok())
    p, slept = ollama(rec)
    reply = p.generate_json("s", "u")
    assert reply.attempts == 3 and len(slept) == 2
    assert 0.75 <= slept[0] <= 1.25 and 1.5 <= slept[1] <= 2.5  # ~1 s, then ~2 s


def test_retries_give_up() -> None:
    p, slept = ollama(Recorder(*[httpx.ReadTimeout("slow")] * 3), max_retries=2)
    with pytest.raises(LLMError, match="timed out after 3 attempt"):
        p.generate_json("s", "u")
    assert len(slept) == 2
    p, _ = ollama(Recorder(httpx.Response(400, text="bad request")))
    with pytest.raises(LLMError, match="answered 400"):  # not transient: no retry
        p.generate_json("s", "u")


def test_ollama_health() -> None:
    down, _ = ollama(Recorder(httpx.ConnectError("refused")))
    h = down.health()
    assert not h.ok and "not running" in h.detail and "docker compose --profile local-llm up -d" in h.detail
    h = ollama(Recorder(httpx.Response(200, json={"models": [{"name": "mistral:latest"}]})))[0].health()
    assert not h.ok and "ollama pull llama3.2:3b" in h.detail
    h = ollama(Recorder(httpx.Response(200, json={"models": [{"name": "llama3.2:3b"}]})))[0].health()
    assert h.ok and h.provider == "ollama" and h.model == "llama3.2:3b"


# --- Nemotron ----------------------------------------------------------------------------------


def test_nemotron_calls_chat_completions_with_the_key_in_the_header_only() -> None:
    rec = Recorder(completion_ok('{"b": 2}'))
    p, _ = nemotron(rec)
    reply = p.generate_json("SYSTEM", "USER")
    assert reply.text == '{"b": 2}' and reply.provider == "nemotron" and reply.model == "nvidia/nemotron-test"
    req = rec.requests[0]
    assert str(req.url) == "https://nvidia.test/v1/chat/completions"
    assert req.headers["authorization"] == f"Bearer {KEY}"
    body = json.loads(req.content)
    assert KEY not in req.content.decode()
    assert body["model"] == "nvidia/nemotron-test" and body["messages"][0] == {"role": "system", "content": "SYSTEM"}
    assert "response_format" not in body


def test_nemotron_without_a_key_fails_before_any_request() -> None:
    rec = Recorder()
    p, _ = nemotron(rec, key=None)
    with pytest.raises(LLMUnavailable, match="NVIDIA_API_KEY is not set"):
        p.generate_json("s", "u")
    h = p.health()
    assert not h.ok and "NVIDIA_API_KEY is not set in .env" in h.detail
    assert rec.requests == []
    assert nemotron(Recorder(), key="   ")[0].health().ok is False  # blank counts as missing


def test_nemotron_429_waits_for_retry_after() -> None:
    rec = Recorder(httpx.Response(429, headers={"retry-after": "7"}), completion_ok())
    p, slept = nemotron(rec)
    assert p.generate_json("s", "u").attempts == 2 and slept == [7.0]


def test_nemotron_errors_are_clear() -> None:
    p, _ = nemotron(Recorder(httpx.Response(401, json={"detail": "unauthorized"})))
    with pytest.raises(LLMUnavailable, match="rejected the key"):
        p.generate_json("s", "u")
    p, _ = nemotron(Recorder(httpx.Response(404)))
    with pytest.raises(LLMUnavailable, match="does not offer model"):
        p.generate_json("s", "u")
    p, _ = nemotron(Recorder(*[httpx.Response(429)] * 3), max_retries=2)
    with pytest.raises(LLMError, match="rate limit"):
        p.generate_json("s", "u")
    p, _ = nemotron(Recorder(httpx.Response(200, json={"choices": []})))
    with pytest.raises(LLMError, match="unexpected response shape"):
        p.generate_json("s", "u")


def test_nemotron_health() -> None:
    models = {"data": [{"id": "nvidia/nemotron-test"}, {"id": "meta/llama-3.1-8b-instruct"}]}
    rec = Recorder(httpx.Response(200, json=models))
    h = nemotron(rec)[0].health()
    assert h.ok and rec.requests[0].url.path == "/v1/models"  # lists models: no chat quota used
    h = nemotron(Recorder(httpx.Response(200, json={"data": [{"id": "other"}]})))[0].health()
    assert not h.ok and "does not list model" in h.detail
    h = nemotron(Recorder(httpx.Response(401)))[0].health()
    assert not h.ok and "rejected the key" in h.detail
    h = nemotron(Recorder(httpx.ConnectError("no route")))[0].health()
    assert not h.ok and "cannot reach" in h.detail


def test_the_key_never_shows_up(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    rec = Recorder(httpx.Response(503), httpx.Response(401, text="bad"), httpx.Response(401))
    p, _ = nemotron(rec, max_retries=1)
    with pytest.raises(LLMUnavailable) as err:
        p.generate_json("s", "u")
    texts = [repr(p), str(p), str(err.value), repr(err.value), caplog.text, p.health().model_dump_json()]
    assert all(KEY not in t for t in texts)
    assert "key_set=True" in repr(p)
    s = Settings(POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", NVIDIA_API_KEY=KEY)
    assert KEY not in repr(s) and KEY not in str(s.model_dump())


# --- rate limit and backoff ----------------------------------------------------------------------


def test_rate_limiter_allows_n_per_minute_then_waits() -> None:
    now = [0.0]
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(40, 60.0, clock=lambda: now[0], sleep=sleep)
    for i in range(40):
        now[0] = i * 0.5  # 40 calls in 20 s
        assert limiter.acquire() == 0.0
    now[0] = 20.0
    assert limiter.acquire() == pytest.approx(40.0)  # the 41st waits until the first is 60 s old
    assert slept == [pytest.approx(40.0)]


def test_nemotron_counts_every_attempt_against_the_limit() -> None:
    calls: list[str] = []

    class CountingLimiter(RateLimiter):
        def acquire(self) -> float:
            calls.append("slot")
            return 0.0

    rec = Recorder(httpx.Response(500), completion_ok())
    p, _ = nemotron(rec, limiter=CountingLimiter(40))
    p.generate_json("s", "u")
    assert calls == ["slot", "slot"]


def test_backoff_grows_and_is_capped() -> None:
    mid = lambda: 0.5  # noqa: E731 - no jitter
    assert [backoff_delay(a, rand=mid) for a in (1, 2, 3, 4)] == [1.0, 2.0, 4.0, 8.0]
    assert backoff_delay(10, rand=mid) == 20.0


# --- choosing the provider -----------------------------------------------------------------------


def settings(**kw) -> Settings:
    return Settings(POSTGRES_USER="x", POSTGRES_PASSWORD="x", POSTGRES_DB="x_test", **kw)


def test_settings_choose_the_provider() -> None:
    p = get_provider(settings(LLM_PROVIDER="ollama", OLLAMA_HOST="http://h:1", OLLAMA_MODEL="m"))
    assert isinstance(p, OllamaProvider) and p.model == "m" and p.host == "http://h:1"
    p = get_provider(settings(LLM_PROVIDER="nemotron", NVIDIA_API_KEY="k", NVIDIA_MODEL="nv/x", NVIDIA_RPM=10))
    assert isinstance(p, NemotronProvider) and p.model == "nv/x" and p._limiter.max_calls == 10
    with pytest.raises(ValueError):
        settings(LLM_PROVIDER="openai")


def test_health_llm_endpoint_uses_the_interface(monkeypatch) -> None:
    from app import main
    from app.llm.provider import LLMHealth

    class Fake:
        def health(self) -> LLMHealth:
            return LLMHealth(provider="fake", model="m", ok=False, detail="Ollama is not running")

    monkeypatch.setattr(main, "get_provider", lambda: Fake())
    res = TestClient(main.app).get("/health/llm")
    assert res.status_code == 200 and res.json() == {"provider": "fake", "model": "m", "ok": False, "detail": "Ollama is not running"}
