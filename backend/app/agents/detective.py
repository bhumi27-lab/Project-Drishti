"""Detective (UNDERSTAND): RAG over MITRE ATT&CK + an LLM (through ``LLMProvider``).

``Detective.assess`` prompts the model with the alert, the UNVERIFIED Sigma hint, the
events, any related events and the retrieved MITRE techniques, and validates the reply
the same way whichever provider answered:

1. one JSON object out of the text (``llm.json_output``);
2. ``DetectiveVerdict``: exact keys and types, allowed actions, confidence 0-1,
   consistent fields;
3. meaning: the technique id is a real ATT&CK technique (its official name replaces the
   model's), and a ``context_query`` passes the same check ``fetch_context`` uses.

An unusable reply gets one retry with the reasons; a second failure, or a provider
that is down, routes the incident to a human. Log text is only ever data: JSON-encoded
inside markers with a per-call random token, under a system prompt that says so.
Every outcome carries audit entries.
"""

import json
import secrets
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from string import Template
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ValidationError

from app.llm.json_output import InvalidModelOutput, extract_json_object
from app.llm.provider import LLMError, LLMProvider, LLMUnavailable
from app.orchestration.state import IncidentState
from app.schemas.verdict import DetectiveVerdict, verdict_json_schema

if TYPE_CHECKING:
    from app.rag.retriever import Retriever

PROMPTS_DIR = Path(__file__).resolve().parents[1] / "llm" / "prompts"
MAX_EVENTS = 15
MAX_RELATED = 20
MAX_MATCHES = 8
MAX_FIELD_CHARS = 500
MAX_ATTEMPTS = 2  # the first try plus one retry
MAX_REPLY_TOKENS = 8192  # a reasoning model (Nemotron) thinks inside this limit too; it ran out before answering at 1,024 and once at 4,096

HINT_NOTE = "UNVERIFIED: a Sigma rule pattern match. Confirm or reject it from the events; do not copy it."
EVENT_TYPES = {1: "process creation", 3: "network connection", 7: "image loaded", 8: "remote thread created",
               10: "process access", 11: "file created", 12: "registry key", 13: "registry value set",
               17: "pipe created", 18: "pipe connected", 22: "DNS query", 23: "file deleted"}


@lru_cache
def prompt(name: str) -> str:
    return (PROMPTS_DIR / f"{name}.md").read_text(encoding="utf-8")


# --- the prompt ------------------------------------------------------------------------------------


def _cut(value: Any, limit: int = MAX_FIELD_CHARS) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"... [{len(value) - limit} more characters]"
    return value


def _event(e: dict[str, Any]) -> dict[str, Any]:
    """The fields of an event worth the model's attention (works for LogOut, NormalizedEvent and ContextEvent dicts)."""
    parsed = e.get("parsed") or {}
    out = {
        "time": e.get("timestamp"),
        "host": e.get("host"),
        "event_id": e.get("event_id"),
        "event_type": EVENT_TYPES.get(e.get("event_id"), "other"),
        "process": e.get("process"),
        "parent_process": e.get("parent_process"),
        "command_line": e.get("command_line"),
        "user": e.get("user"),
        "src_ip": e.get("src_ip"),
        "dst_ip": e.get("dst_ip"),
        "target": e.get("target") or parsed.get("TargetImage") or parsed.get("TargetFilename") or parsed.get("TargetObject"),
        "granted_access": parsed.get("GrantedAccess"),
        "process_guid": e.get("process_guid") or parsed.get("ProcessGuid") or parsed.get("SourceProcessGUID") or parsed.get("SourceProcessGuid"),
    }
    return {k: _cut(v) for k, v in out.items() if v not in (None, "")}


def _related(item: dict[str, Any]) -> dict[str, Any]:
    if item.get("kind") == "process_chain":
        return {
            "kind": "process_chain (the process first, then its parent, grandparent, ...)",
            "links": [{k: _cut(v) for k, v in {"image": link.get("image"), "command_line": link.get("command_line"),
                                                "user": link.get("user"), "time": link.get("timestamp")}.items() if v}
                      for link in item.get("links", [])],
        }
    return {"kind": "event", **_event(item)}


def _match(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "technique_id": m.get("technique_id"),
        "name": m.get("full_name") or m.get("name"),
        "tactics": m.get("tactic_names") or m.get("tactics"),
        "similarity": m.get("similarity"),
        "found_by": m.get("source"),
        "description": _cut(m.get("excerpt"), 400),
    }


def prompt_data(alert: dict[str, Any], sigma_hint: dict[str, Any], events: list[dict[str, Any]],
                related_events: list[dict[str, Any]], mitre_matches: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "alert": {k: alert.get(k) for k in ("host", "rule_title", "severity", "detection", "first_seen", "last_seen",
                                             "hit_count", "anomaly_score")},
        "sigma_hint": {
            "verified": False,
            "note": HINT_NOTE,
            "techniques": sigma_hint.get("techniques", []),
            "rules": [{"title": r.get("title"), "level": r.get("level"), "techniques": r.get("techniques"), "detection": r.get("detection")}
                      for r in sigma_hint.get("rules", [])],
        },
        "events": [_event(e) for e in events[:MAX_EVENTS]],
        "events_not_shown": max(0, len(events) - MAX_EVENTS),
        "related_events": [_related(r) for r in related_events[:MAX_RELATED]],
        "mitre_matches": [_match(m) for m in mitre_matches[:MAX_MATCHES]],
    }


def build_user_message(data: dict[str, Any], boundary: str | None = None) -> tuple[str, str]:
    """(message, boundary). The data is JSON-encoded, so quotes and newlines in log text are escaped."""
    blob = json.dumps(data, ensure_ascii=False, indent=1, default=str)
    boundary = boundary or secrets.token_hex(8)
    while boundary in blob:  # a log line cannot guess a fresh random token; this is belt and braces
        boundary = secrets.token_hex(8)
    return Template(prompt("detective_user")).substitute(boundary=boundary, data=blob), boundary


# --- validation ----------------------------------------------------------------------------------


def _errors(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors()[:6]:
        where = ".".join(str(p) for p in err["loc"]) or "reply"
        parts.append(f"{where}: {err['msg']}")
    return "; ".join(parts)


def validate_reply(text: str, alert: dict[str, Any], known_techniques: dict[str, str] | None) -> DetectiveVerdict:
    """Raise ``InvalidModelOutput`` with reasons the model can act on, or return the checked verdict."""
    from app.agents.watcher import resolve_context_query

    raw = extract_json_object(text)
    try:
        verdict = DetectiveVerdict.model_validate(raw)
    except ValidationError as exc:
        raise InvalidModelOutput(_errors(exc)) from exc
    if verdict.technique_id and known_techniques is not None:
        official = known_techniques.get(verdict.technique_id)
        if official is None:
            raise InvalidModelOutput(f"technique_id {verdict.technique_id} is not a current MITRE ATT&CK Enterprise technique")
        verdict.technique_name = official  # the official name, not the model's spelling
    if verdict.context_query is not None:
        try:
            resolve_context_query(verdict.context_query, alert)
        except ValueError as exc:
            msg = _errors(exc) if isinstance(exc, ValidationError) else str(exc)
            raise InvalidModelOutput(f"context_query: {msg}") from exc
    return verdict


# --- the Detective -------------------------------------------------------------------------------


class DetectiveOutcome(BaseModel):
    verdict: DetectiveVerdict | None
    route: Literal["gate", "context", "human"]  # gate: verdict to the Confidence Gate; context: ask the Watcher; human: no usable verdict
    reason: str  # one line, for the audit trail and the dashboard
    attempts: int
    provider: str
    model: str
    latency_ms: int
    errors: list[str]
    audit: list[dict[str, Any]]


def _audit(event: str, details: dict[str, Any]) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "actor": "detective", "event": event, "details": details}


@lru_cache(maxsize=1)
def known_attack_techniques() -> dict[str, str] | None:
    """id -> official full name from data/mitre/techniques.json, or None if it was never downloaded."""
    from app.rag.mitre_data import TECHNIQUES_PATH, load_techniques

    if not TECHNIQUES_PATH.exists():
        return None
    return {t.id: t.full_name for t in load_techniques().techniques}


class Detective:
    def __init__(self, provider: LLMProvider, known_techniques: dict[str, str] | None = None,
                 temperature: float = 0.1, max_tokens: int = MAX_REPLY_TOKENS) -> None:
        self.provider = provider
        self.known_techniques = known_techniques
        self.temperature = temperature
        self.max_tokens = max_tokens

    def assess(self, alert: dict[str, Any], sigma_hint: dict[str, Any], events: list[dict[str, Any]],
               related_events: list[dict[str, Any]] | None = None, mitre_matches: list[dict[str, Any]] | None = None,
               *, allow_more_context: bool = True) -> DetectiveOutcome:
        """One assessment: up to two LLM calls (the second only if the first reply is unusable)."""
        data = prompt_data(alert, sigma_hint, events, related_events or [], mitre_matches or [])
        user, _ = build_user_message(data)
        system = prompt("detective_system")
        audit: list[dict[str, Any]] = []
        errors: list[str] = []
        latency = 0
        base = {"provider": self.provider.name, "model": self.provider.model}

        def outcome(verdict: DetectiveVerdict | None, route: str, reason: str, attempts: int) -> DetectiveOutcome:
            return DetectiveOutcome(verdict=verdict, route=route, reason=reason, attempts=attempts,  # type: ignore[arg-type]
                                    latency_ms=latency, errors=errors, audit=audit, **base)

        message = user
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                reply = self.provider.generate_json(system, message, schema=verdict_json_schema(),
                                                    temperature=self.temperature, max_tokens=self.max_tokens)
            except LLMUnavailable as exc:
                errors.append(str(exc))
                audit.append(_audit("llm_unavailable", {**base, "error": str(exc)}))
                return outcome(None, "human", f"LLM unavailable: {exc}", attempt)
            except LLMError as exc:
                errors.append(str(exc))
                audit.append(_audit("llm_failed", {**base, "error": str(exc)}))
                return outcome(None, "human", f"LLM failed: {exc}", attempt)
            latency += reply.latency_ms
            try:
                verdict = validate_reply(reply.text, alert, self.known_techniques)
            except InvalidModelOutput as exc:
                errors.append(str(exc))
                audit.append(_audit("invalid_output", {**base, "attempt": attempt, "error": str(exc), "reply_start": reply.text[:300]}))
                message = user + "\n\n" + Template(prompt("detective_retry")).substitute(errors=str(exc))
                continue
            if verdict.needs_more_context and allow_more_context:
                route, reason = "context", "the Detective asked the Watcher for more context"
            else:
                route, reason = "gate", "verdict ready for the Confidence Gate"
            audit.append(_audit("verdict", {**base, "attempt": attempt, "route": route, "latency_ms": latency,
                                            **verdict.model_dump(mode="json", exclude={"reasoning"}),
                                            "reasoning": verdict.reasoning[:500]}))
            return outcome(verdict, route, reason, attempt)

        audit.append(_audit("routed_to_human", {**base, "reason": "no valid verdict after one retry", "errors": errors}))
        return outcome(None, "human", "the LLM gave no valid verdict after one retry", MAX_ATTEMPTS)


# --- the graph node --------------------------------------------------------------------------------


RETRIEVAL_EVENTS = {"mitre_retrieved", "retrieval_failed", "retrieval_skipped"}
HEALTH_TTL_SECONDS = 30.0


class HealthCheck:
    """``provider.health()`` before the Detective asks, so a provider that is down gives a clear reason, not a timeout.

    A healthy answer is reused for ``ttl`` seconds (Nemotron's check is an API call); a failed one is not,
    so a provider that comes back is used at once.
    """

    def __init__(self, provider: LLMProvider, ttl: float = HEALTH_TTL_SECONDS, clock: Callable[[], float] | None = None) -> None:
        import threading
        import time

        self._provider = provider
        self._ttl = ttl
        self._clock = clock or time.monotonic
        self._ok_until = float("-inf")
        self._lock = threading.Lock()  # investigations can run in parallel threads

    def __call__(self) -> tuple[bool, str]:
        with self._lock:
            if self._clock() < self._ok_until:
                return True, "healthy (checked recently)"
            try:
                health = self._provider.health()
            except Exception as exc:  # a health check must never crash the investigation
                return False, f"{type(exc).__name__}: {str(exc)[:200]}"
            if health.ok:
                self._ok_until = self._clock() + self._ttl
            return health.ok, health.detail


def _retrieve(retriever: "Retriever | None", state: IncidentState) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """MITRE matches for the alert, once per incident. A store that is down is audited, not fatal."""
    if retriever is None:
        return [], _audit("retrieval_skipped", {"reason": "no retriever configured"})
    hints = list((state.get("alert") or {}).get("mitre_hints") or (state.get("sigma_hint") or {}).get("techniques") or [])
    try:
        result = retriever.retrieve(hints, state.get("events") or [])
    except Exception as exc:  # ChromaDB down, embedder missing: the Detective still reasons, the Gate sees no MITRE signal
        return [], _audit("retrieval_failed", {"error": str(exc)[:300]})
    matches = [m.model_dump(mode="json") for m in result.matches]
    return matches, _audit("mitre_retrieved", {
        "query": result.query[:500],
        "hinted": [(m.technique_id, m.similarity) for m in result.hinted],
        "semantic": [(m.technique_id, m.similarity) for m in result.semantic],
        "missing_hints": result.missing_hints,
    })


def detective_node(detective: Detective, retriever: "Retriever | None" = None,
                   health: HealthCheck | None = None) -> Callable[[IncidentState], IncidentState]:
    """The graph node: retrieve (first visit only), check the provider (if ``health`` is given), assess, set ``llm_verdict``.

    While ``context_requests`` is below the limit the Detective may ask for more context;
    after that its verdict goes on as it is (``route`` "gate"), so the loop always ends.
    """
    from app.agents.watcher import MAX_CONTEXT_REQUESTS

    def node(state: IncidentState) -> IncidentState:
        audit = list(state.get("audit", []))
        matches = list(state.get("mitre_matches") or [])
        if not any(a.get("event") in RETRIEVAL_EVENTS for a in audit):  # first visit: retrieve once per incident
            matches, entry = _retrieve(retriever, state)
            audit.append(entry)
        if health is not None:
            ok, detail = health()
            if not ok:
                base = {"provider": detective.provider.name, "model": detective.provider.model}
                reason = f"LLM health check failed: {detail}"
                verdict = {"route": "human", "reason": reason, "attempts": 0, "latency_ms": 0, "errors": [detail], **base}
                entry = _audit("llm_unavailable", {**base, "error": detail, "stage": "health check"})
                return {**state, "mitre_matches": matches, "llm_verdict": verdict, "audit": audit + [entry]}
        out = detective.assess(
            state.get("alert") or {},
            state.get("sigma_hint") or {},
            state.get("events") or [],
            state.get("related_events") or [],
            matches,
            allow_more_context=state.get("context_requests", 0) < MAX_CONTEXT_REQUESTS,
        )
        verdict = out.verdict.model_dump(mode="json") if out.verdict else {}
        meta = {"route": out.route, "reason": out.reason, "provider": out.provider, "model": out.model,
                "attempts": out.attempts, "latency_ms": out.latency_ms, "errors": out.errors}
        return {**state, "mitre_matches": matches, "llm_verdict": {**verdict, **meta}, "audit": audit + out.audit}

    return node


def after_detective(state: IncidentState) -> Literal["fetch_context", "gate", "human"]:
    """Where the graph goes next: more context (within the limit), the Gate, or a human."""
    from app.agents.watcher import MAX_CONTEXT_REQUESTS

    route = (state.get("llm_verdict") or {}).get("route", "human")
    if route == "context" and state.get("context_requests", 0) < MAX_CONTEXT_REQUESTS:
        return "fetch_context"
    if route in ("context", "gate"):
        return "gate"
    return "human"
