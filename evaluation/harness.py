"""Run the real Drishti pipeline on a replay slice, in a database of its own.

Everything that decides is the app's own code and settings: the Watcher (Sigma, fallback checks,
Isolation Forest), the investigation queue and its delay, the graph, the retriever, the Detective's
prompt and checks, the Confidence Gate and the simulated Bouncer. What is added around it:

- database ``drishti_eval`` only; every function that writes checks the connection first;
- events carry no scenario name, so it cannot reach a prompt;
- the Detective's node gets masked evidence (``masking.py``) and every prompt is checked for
  answers before it is sent; a leak stops the call;
- the HTTP layer is recorded (time, status, why the reply ended, tokens), never the headers;
- NVIDIA_RPM is also kept across restarts.

Import this module before anything from ``app``: it chooses the database.
"""

import asyncio
import json
import os
import sys
import time
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
# The evaluation uses drishti_eval; scripts/run_demo.py sets DRISHTI_HARNESS_DB=drishti_demo. No other database is allowed.
EVAL_DB = os.environ.get("DRISHTI_HARNESS_DB", "drishti_eval")
if EVAL_DB not in ("drishti_eval", "drishti_demo"):
    raise RuntimeError(f"DRISHTI_HARNESS_DB must be drishti_eval or drishti_demo, not {EVAL_DB!r}")

if "app.core.config" in sys.modules:
    raise RuntimeError("import evaluation/harness.py before any app module: it sets the database")
sys.path.insert(0, str(ROOT / "backend"))
os.environ["POSTGRES_DB"] = EVAL_DB
os.environ["AUTO_INVESTIGATE"] = "false"  # the app's own queue stays off; the harness runs one itself
os.environ["MITIGATION_MODE"] = "simulated"

import httpx  # noqa: E402
from sqlalchemy import create_engine, select, text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.db.investigation_models import Action, Investigation  # noqa: E402
from app.db.live_models import Alert, Log  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.ingest.normalize import normalize_file  # noqa: E402
from app.llm.provider import LLMHealth, LLMReply, RateLimiter  # noqa: E402
from app.services.event_hub import EventHub  # noqa: E402
from app.services.event_pipeline import REPLAY_DIR, SIGMA_RULES_DIR, EventPipeline, load_anomaly_model  # noqa: E402

from masking import mask, prompt_leaks  # noqa: E402

CACHE = ROOT / "evaluation" / "results" / ".progress"
TABLES = ("alerts, logs, investigations, context_requests, actions, approvals, audit_log, blocklist, isolated_hosts, "
          "killed_processes, checkpoints, checkpoint_blobs, checkpoint_writes")


# --- the database -----------------------------------------------------------------------------------


def require_eval_database() -> None:
    with SessionLocal() as db:
        name = db.scalar(text("select current_database()"))
    if name != EVAL_DB:
        raise RuntimeError(f"refusing to run: connected to {name!r}, not {EVAL_DB!r}")


def prepare_database() -> None:
    """Create ``drishti_eval`` if it is missing and migrate it. No other database is changed."""
    from alembic import command
    from alembic.config import Config

    from app.orchestration.checkpointer import close_checkpointer, open_checkpointer

    url = make_url(get_settings().DATABASE_URL)
    assert url.database == EVAL_DB
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        if not conn.execute(text("select 1 from pg_database where datname = :n"), {"n": EVAL_DB}).scalar():
            conn.execute(text(f'create database "{EVAL_DB}"'))
    admin.dispose()
    cfg = Config()
    cfg.set_main_option("script_location", str(ROOT / "backend" / "alembic"))
    command.upgrade(cfg, "head")
    close_checkpointer(open_checkpointer())  # LangGraph's own tables
    require_eval_database()


def empty_database() -> None:
    """Each slice starts clean, so no scenario's history or blocks affect the next. ``drishti_eval`` only."""
    require_eval_database()
    with SessionLocal() as db:
        db.execute(text(f"truncate {TABLES} restart identity cascade"))
        db.commit()


# --- the LLM ----------------------------------------------------------------------------------------


class PromptLeak(RuntimeError):
    """The prompt would have given the answer away. It was not sent."""


class RecordingTransport(httpx.BaseTransport):
    """Passes requests on and notes what came back. Request headers (the API key) are never kept."""

    def __init__(self) -> None:
        self._inner = httpx.HTTPTransport()
        self.calls: list[dict[str, Any]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        call: dict[str, Any] = {"at": datetime.now(UTC).isoformat(), "kind": "chat" if request.url.path.endswith("/chat/completions") else "health"}
        self.calls.append(call)
        started = time.perf_counter()
        try:
            response = self._inner.handle_request(request)
            response.read()
        except Exception as exc:
            call |= {"seconds": round(time.perf_counter() - started, 2), "error": type(exc).__name__}
            raise
        call |= {"seconds": round(time.perf_counter() - started, 2), "status": response.status_code}
        if call["kind"] == "chat" and response.status_code == 200:
            try:
                body = response.json()
                choice = body["choices"][0]
                message = choice["message"]
                call |= {"finish_reason": choice.get("finish_reason"), "usage": body.get("usage"), "reply": message.get("content"),
                         "reasoning_chars": len(message.get("reasoning_content") or message.get("reasoning") or "")}
            except (KeyError, IndexError, TypeError, ValueError):
                call["error"] = "unexpected reply shape"
        return response

    def close(self) -> None:
        self._inner.close()


class LastingRateLimiter(RateLimiter):
    """The app's sliding-window limiter, with its window on disk: a restart cannot send a second burst."""

    def __init__(self, max_calls: int, path: Path) -> None:
        super().__init__(max_calls, 60.0, clock=time.time)
        self._path = path
        if path.exists():
            self._calls.extend(t for t in json.loads(path.read_text()) if 0 <= time.time() - t < 60.0)

    def acquire(self) -> float:
        waited = super().acquire()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(list(self._calls)))
        return waited


class GuardedProvider:
    """The real provider behind a last check: a prompt whose evidence names an answer is never sent."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.name, self.model = inner.name, inner.model
        self.prompts: list[str] = []
        self.blocked: list[list[str]] = []

    def generate_json(self, system: str, user: str, **options: Any) -> LLMReply:
        if found := prompt_leaks(user):
            self.blocked.append(found)
            raise PromptLeak(f"the prompt names an answer: {found}")
        self.prompts.append(user)
        return self._inner.generate_json(system, user, **options)

    def health(self) -> LLMHealth:
        return self._inner.health()


def nemotron() -> tuple[GuardedProvider, RecordingTransport]:
    """The configured Nemotron provider, recorded and guarded. Two calls a minute are left for health checks."""
    from app.llm.nemotron_client import NemotronProvider

    s = get_settings()
    if s.LLM_PROVIDER != "nemotron":
        raise RuntimeError(f"LLM_PROVIDER is {s.LLM_PROVIDER!r} in .env, expected 'nemotron'")
    transport = RecordingTransport()
    provider = NemotronProvider(s.NVIDIA_API_KEY, s.NVIDIA_MODEL, s.NVIDIA_BASE_URL, timeout=s.LLM_TIMEOUT_SECONDS,
                                max_retries=s.LLM_MAX_RETRIES, transport=transport,
                                limiter=LastingRateLimiter(max(1, s.NVIDIA_RPM - 2), CACHE / "nvidia_calls.json"))
    return GuardedProvider(provider), transport


# --- one slice through the whole pipeline -------------------------------------------------------------


class RecordingHub(EventHub):
    """Notes when each alert and stage change was announced."""

    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[datetime, str, dict[str, Any]]] = []

    def publish(self, event_type: str, data: Any) -> None:
        if event_type != "log":
            self.seen.append((datetime.now(UTC), event_type, data.model_dump(mode="json") if hasattr(data, "model_dump") else data))
        super().publish(event_type, data)


def masked(node: Callable[[Any], Any]) -> Callable[[Any], Any]:
    """The Detective's node on masked evidence. The state keeps the original events for the gate and the Bouncer."""
    def run(state: Any) -> Any:
        out = node({**state, "events": mask(state.get("events") or []), "related_events": mask(state.get("related_events") or [])})
        return {**out, "events": state.get("events") or [], "related_events": state.get("related_events") or []}
    return run


def run_slice(slice_file: str, provider: Any, retriever: Any, *, delay_seconds: float, speed: float,
              hub: RecordingHub | None = None, fresh: bool = True) -> dict[str, Any]:
    """Replay one slice live into an empty ``drishti_eval`` and investigate every alert it raises.

    ``speed`` 1 keeps the recording's own gaps (each at most 2 s, as the app's replayer does).
    ``hub`` may print as it goes (the demo); ``fresh=False`` keeps earlier slices' incidents (the demo; the
    evaluation always starts clean). Only the alerts this slice raised are returned.
    """
    from functools import partial

    from app.agents.bouncer import respond
    from app.agents.confidence_gate import decide
    from app.agents.detective import Detective, HealthCheck, detective_node, known_attack_techniques
    from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest, fetch_context, watch
    from app.ingest.slicing import load_sigma_rules
    from app.orchestration.checkpointer import close_checkpointer, open_checkpointer
    from app.orchestration.graph import build_graph
    from app.services.incident_service import IncidentService
    from app.services.investigation_queue import InvestigationQueue
    from app.services.replay_service import plan_delays

    if fresh:
        empty_database()
    else:
        require_eval_database()
    hub = hub or RecordingHub()
    saver = open_checkpointer()
    detective = masked(detective_node(Detective(provider, known_attack_techniques()), retriever, HealthCheck(provider)))
    graph = build_graph(watcher=watch, detective=detective, fetch_context=fetch_context, gate=partial(decide, settings=get_settings()),
                        bouncer=respond, checkpointer=saver)
    queue = InvestigationQueue(lambda: IncidentService(SessionLocal, graph, hub), delay_seconds=delay_seconds)
    watcher = WatcherLite(SessionLocal, hub, load_sigma_rules(SIGMA_RULES_DIR), fallback_techniques_from_manifest(REPLAY_DIR),
                          anomaly=load_anomaly_model(), on_alert=queue.on_alert)
    pipeline = EventPipeline(SessionLocal, hub, on_event=watcher.handle)
    events = list(normalize_file(REPLAY_DIR / slice_file, scenario=None))  # no scenario name goes in
    delays = plan_delays([e.timestamp.timestamp() for e in events], speed)

    async def play() -> None:
        loop = asyncio.get_running_loop()
        start, due = loop.time(), 0.0
        for event, pause in zip(events, delays, strict=True):
            due += pause
            if (wait := start + due - loop.time()) > 0:
                await asyncio.sleep(wait)
            await pipeline.process(event.model_copy(update={"timestamp": datetime.now(UTC)}))

    queue.start()
    try:
        started = datetime.now(UTC)
        hub.seen.clear()
        asyncio.run(play())
        replay_done = datetime.now(UTC)
        if not queue.wait_idle(3600):
            raise RuntimeError("the investigations did not finish within an hour")
    finally:
        queue.stop()
        close_checkpointer(saver)
    return {"slice": slice_file, "events": len(events), "started": started.isoformat(), "replay_done": replay_done.isoformat(),
            "match_errors": watcher.match_errors, "arrived": _arrivals(), "incidents": _collect(hub)}


def _arrivals() -> dict[str, str]:
    """When each event (by Sysmon record id) reached the pipeline."""
    with SessionLocal() as db:
        return {r.parsed["EventRecordID"]: r.timestamp.isoformat() for r in db.scalars(select(Log))}


def _collect(hub: RecordingHub) -> list[dict[str, Any]]:
    """Every alert the slice raised, with its investigation (``verdict`` etc. None if it never got one)."""
    with SessionLocal() as db:
        out = []
        announced = {d["id"] for _, kind, d in hub.seen if kind == "alert"}  # this slice's alerts only
        for alert, inv in db.execute(select(Alert, Investigation).outerjoin(Investigation, Investigation.alert_id == Alert.id).order_by(Alert.created_at)).all():
            if str(alert.id) not in announced:
                continue
            logs = {str(r.id): r for r in db.scalars(select(Log).where(Log.id.in_(alert.event_ids)))}
            alert_info = {
                "key": alert.correlation_key,
                "records": [logs[i].parsed["EventRecordID"] for i in alert.event_ids if i in logs],
                "record_times": {logs[i].parsed["EventRecordID"]: logs[i].timestamp.isoformat() for i in alert.event_ids if i in logs},
                "rule_hits": alert.rule_hits, "hints": alert.mitre_hints, "anomaly_score": alert.anomaly_score, "severity": alert.severity,
                "alert_at": min(at for at, kind, d in hub.seen if kind == "alert" and d["id"] == str(alert.id)).isoformat(),
            "rule_title": alert.rule_title, "host": alert.host,
                "hit_count": alert.hit_count, "detection": alert.detection,
            }
            if inv is None:
                out.append(alert_info | {"verdict": None, "decision": None, "stages": [], "actions": []})
                continue
            stages = [(at, d["to"]) for at, kind, d in hub.seen if kind == "stage_change" and d["incident_id"] == str(inv.id)]
            out.append(alert_info | {
                "stages": [{"at": at.isoformat(), "to": to} for at, to in stages],
                "verdict": inv.state.get("llm_verdict"), "mitre_matches": [
                    {k: m[k] for k in ("technique_id", "full_name", "source", "similarity")} for m in inv.state.get("mitre_matches") or []],
                "context_requests": inv.state.get("context_requests"), "decision": inv.decision, "status": inv.status, "stage": inv.stage,
                "confidence": inv.confidence, "breakdown": inv.confidence_breakdown, "proposed_action": inv.proposed_action,
                "actions": [{"type": a.type, "target": a.target, "mode": a.mode, "by": a.executed_by, "success": a.success,
                             "at": a.created_at.isoformat()} for a in db.scalars(select(Action).where(Action.investigation_id == inv.id))],
                "audit": [{"actor": a["actor"], "event": a["event"], "at": a["at"]} for a in inv.state.get("audit") or []],
            })
        return out


def run_sigma_only(slice_file: str, *, speed: float) -> dict[str, Any]:
    """The baseline: every raw Sigma rule match is an alert. No fallback checks, no correlation, no LLM, no gate.

    The events go through the same pipeline (stored, announced) so the timing is comparable.
    """
    from app.ingest.slicing import load_sigma_rules
    from app.services.replay_service import plan_delays

    empty_database()
    rules = load_sigma_rules(SIGMA_RULES_DIR)
    matches: list[dict[str, Any]] = []

    async def check(event: Any, _out: Any) -> None:
        for hit in rules.match_event(event.parsed):
            matches.append({"record": event.parsed["EventRecordID"], "at": datetime.now(UTC).isoformat(), "rule_file": hit.rule_file,
                            "title": hit.title, "level": hit.level, "techniques": list(hit.techniques), "tactics": list(hit.tactics)})

    pipeline = EventPipeline(SessionLocal, RecordingHub(), on_event=check)
    events = list(normalize_file(REPLAY_DIR / slice_file, scenario=None))
    delays = plan_delays([e.timestamp.timestamp() for e in events], speed)

    async def play() -> None:
        loop = asyncio.get_running_loop()
        start, due = loop.time(), 0.0
        for event, pause in zip(events, delays, strict=True):
            due += pause
            if (wait := start + due - loop.time()) > 0:
                await asyncio.sleep(wait)
            await pipeline.process(event.model_copy(update={"timestamp": datetime.now(UTC)}))

    asyncio.run(play())
    return {"slice": slice_file, "events": len(events), "speed": speed, "match_errors": rules.match_errors, "arrived": _arrivals(),
            "matches": matches}


def call_summary(calls: list[dict[str, Any]]) -> dict[str, Any]:
    chat = [c for c in calls if c["kind"] == "chat"]
    return {"llm_calls": len(chat), "health_checks": len(calls) - len(chat), "ended_because": dict(Counter(c.get("finish_reason") or c.get("error") or f"HTTP {c.get('status')}" for c in chat)),
            "llm_seconds": round(sum(c["seconds"] for c in chat), 2)}
