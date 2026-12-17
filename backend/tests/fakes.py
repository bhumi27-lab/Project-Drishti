"""Test doubles shared by the Detective tests: an LLM provider that answers from a script (no network)."""

import json
from collections.abc import Callable
from typing import Any

from app.llm.provider import LLMHealth, LLMReply


class FakeProvider:
    """Replies come from a list (strings, dicts -> JSON, or exceptions to raise), or from a function of the prompt."""

    name = "fake"
    model = "fake-1"

    def __init__(self, *replies: Any, respond: Callable[[str, str], Any] | None = None, healthy: bool = True,
                 health_detail: str = "fake provider") -> None:
        self.replies = list(replies)
        self.respond = respond
        self.healthy = healthy
        self.health_detail = health_detail
        self.health_checks = 0
        self.calls: list[dict[str, Any]] = []

    def generate_json(self, system: str, user: str, *, schema: dict[str, Any] | None = None,
                      temperature: float = 0.1, max_tokens: int = 1024) -> LLMReply:
        self.calls.append({"system": system, "user": user, "schema": schema, "temperature": temperature})
        item = self.respond(system, user) if self.respond else self.replies.pop(0)
        if isinstance(item, Exception):
            raise item
        text = item if isinstance(item, str) else json.dumps(item)
        return LLMReply(text=text, provider=self.name, model=self.model, latency_ms=5, attempts=1)

    def health(self) -> LLMHealth:
        self.health_checks += 1
        return LLMHealth(provider=self.name, model=self.model, ok=self.healthy, detail=self.health_detail)


def verdict(**overrides: Any) -> dict[str, Any]:
    """A valid Detective reply; override any key."""
    base = {
        "technique_id": "T1003.001",
        "technique_name": "LSASS Memory",
        "is_malicious": True,
        "confidence": 0.9,
        "reasoning": "procdump.exe opened lsass.exe with full access (0x1fffff), the pattern of an LSASS memory dump.",
        "suggested_action": "isolate_host",
        "needs_more_context": False,
        "context_query": None,
        "agrees_with_hint": True,
    }
    return {**base, **overrides}
