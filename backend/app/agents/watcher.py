"""Watcher (SEE): ingests logs, filters noise, detects anomalies, fetches history.

Tier 1: Sigma rules through Vedang's SigmaScanEngine (``WatcherLite`` below).
Tier 2: Isolation Forest over per-host time windows (``agents/anomaly.py``); its score goes on the alert.
Also serves Detective's context requests via fetch_context() (``services/context_service.py``).

``WatcherLite`` is the demo slice: it checks every replayed event as it arrives and
turns a hit into an alert. It never looks at the ``scenario`` label of an event
(that is the answer key), only at the event's own fields.
"""

import asyncio
import logging
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import UUID

import yaml
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool

from app.agents.anomaly import AnomalyModel, WindowEvent, event_time, window_at
from app.db.live_models import Alert, Log
from app.db.session import SessionLocal
from app.ingest.slicing import FALLBACK_PREDICATES, SigmaRules
from app.orchestration.state import IncidentState
from app.schemas.alert import AlertOut, SigmaHint
from app.schemas.context import ContextQuery
from app.schemas.event import NormalizedEvent
from app.schemas.log import LogOut
from app.services import context_service
from app.services.alert_service import incident_links
from app.services.event_hub import EventHub

log = logging.getLogger(__name__)

CORRELATION_WINDOW_SECONDS = 60.0  # hits on one host for one technique within this gap join the same alert
RECENT_EVENTS_PER_HOST = 2000  # Tier-2 window buffer (a 60 s window on a busy DC is a few hundred)
MAX_ALERT_SPAN_SECONDS = 600.0  # an alert covers at most this long; after that a new one opens
MAX_EVENT_IDS = 500  # an alert lists at most this many log ids

Severity = Literal["low", "medium", "high", "critical"]

# ATT&CK technique names (the ones the demo scenarios and their Sigma rules point at).
TECHNIQUE_NAMES: dict[str, str] = {
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1033": "System Owner/User Discovery",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1055": "Process Injection",
    "T1055.001": "Process Injection: Dynamic-link Library Injection",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1569.002": "System Services: Service Execution",
}

# Alerts raised by a fallback predicate (the rule that would normally catch it cannot load yet).
FALLBACK_INFO: dict[str, tuple[str, Severity]] = {
    "T1021.002": ("PsExec tool execution", "low"),
    "T1033": ("Whoami utility execution", "low"),
    "T1055": ("Remote thread created in another process", "medium"),
    "T1059": ("Encoded PowerShell command line", "high"),
}

_LEVELS: dict[str, Severity] = {"low": "low", "medium": "medium", "high": "high", "critical": "critical"}
_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Detection:
    key: str  # what repeated hits are merged on: the rule file, or "fallback:<technique>"
    rule_title: str
    rule_file: str | None
    technique_id: str | None  # the one technique the alert is filed under
    technique_name: str | None
    severity: Severity
    detection: Literal["sigma", "fallback"]
    rule_id: str | None = None  # Sigma rule UUID
    techniques: tuple[str, ...] = ()  # every ATT&CK technique the rule's tags name
    tactics: tuple[str, ...] = ()
    status: str | None = None  # the Sigma rule's own status, e.g. "deprecated"; None for a fallback check

    def rule_hit(self) -> dict:
        """This detection as an ``alerts.rule_hits`` entry (one hit so far)."""
        return {
            "rule_id": self.rule_id,
            "rule_file": self.rule_file,
            "title": self.rule_title,
            "level": self.severity,
            "status": self.status,
            "detection": self.detection,
            "techniques": list(self.techniques),
            "tactics": list(self.tactics),
            "hits": 1,
        }


def merge_rule_hit(rule_hits: list[dict], d: Detection) -> list[dict]:
    """``rule_hits`` with one more hit by ``d``: its entry counts up, or a new entry is added. Returns a new list."""
    def same(h: dict) -> bool:
        return h["rule_file"] == d.rule_file if d.rule_file else h["rule_file"] is None and h["techniques"] == list(d.techniques)

    if any(same(h) for h in rule_hits):
        return [{**h, "hits": h["hits"] + 1} if same(h) else h for h in rule_hits]
    return [*rule_hits, d.rule_hit()]


def correlation_key(d: Detection) -> str:
    """What hits are merged on (with the host): the ATT&CK technique without sub-technique, else the rule itself."""
    if d.technique_id:
        return d.technique_id.split(".")[0].upper()  # T1003.001 and T1003 correlate; T1059 fallback meets T1059.001 Sigma
    return f"rule:{d.rule_file or d.key}"


def mitre_hints_of(rule_hits: list[dict]) -> list[str]:
    """The technique ids named by these rules, first-seen order, no duplicates."""
    return list(dict.fromkeys(t for h in rule_hits for t in h["techniques"]))


def primary_technique(rule_file: str, techniques: Sequence[str]) -> str | None:
    """The technique an alert is filed under: the one the rule file is named after (t1053_* -> T1053.005), else the rule's first tag."""
    prefix = rule_file.split("_", 1)[0].upper()  # "T1053"
    return next((t for t in techniques if t.split(".")[0] == prefix), techniques[0] if techniques else None)


def fallback_techniques_from_manifest(replay_dir: Path) -> set[str]:
    """Techniques whose rules cannot detect them yet (``anchor: fallback`` in the replay manifest)."""
    data = yaml.safe_load((replay_dir / "manifest.yaml").read_text(encoding="utf-8"))
    return {s["scenario"] for s in data["scenarios"] if s["anchor"] == "fallback"}


class WatcherLite:
    def __init__(
        self,
        session_factory: "sessionmaker[Session]",
        hub: EventHub,
        rules: SigmaRules,
        fallback_techniques: Iterable[str] = (),
        window_seconds: float = CORRELATION_WINDOW_SECONDS,
        max_span_seconds: float = MAX_ALERT_SPAN_SECONDS,
        anomaly: AnomalyModel | None = None,
        on_alert: "Callable[[AlertOut], Awaitable[None]] | None" = None,
    ) -> None:
        self._session_factory = session_factory
        self._hub = hub
        self._rules = rules
        self._fallback = [t for t in fallback_techniques if t in FALLBACK_PREDICATES and t in FALLBACK_INFO]
        self._window = timedelta(seconds=window_seconds)
        self._max_span = timedelta(seconds=max_span_seconds)
        self._lock = asyncio.Lock()  # two overlapping replays must not both open the same alert
        self._anomaly = anomaly  # Tier 2; None = no model file, alerts keep anomaly_score null
        self._recent: dict[str, deque[WindowEvent]] = {}  # per host, the last events, for Tier-2 windows
        self._on_alert = on_alert  # told about every new or updated alert (the investigation queue)

    @property
    def match_errors(self) -> int:
        """Sigma rule evaluation errors so far (counted and logged once per rule by the engine)."""
        return self._rules.match_errors

    def forget(self) -> None:
        """Forget the recent events kept for Tier-2 windows (the stored data was reset)."""
        self._recent.clear()

    # --- detection (pure) ------------------------------------------------------

    def detect(self, event: NormalizedEvent) -> list[Detection]:
        """Every detection this one event triggers. Looks only at the event's own fields."""
        found: list[Detection] = []
        for hit in self._rules.match_event(event.parsed):  # rules were loaded once, at startup
            technique = primary_technique(hit.rule_file, hit.techniques)
            found.append(
                Detection(
                    key=hit.rule_file,
                    rule_title=hit.title,
                    rule_file=hit.rule_file,
                    technique_id=technique,
                    technique_name=TECHNIQUE_NAMES.get(technique) if technique else None,
                    severity=_LEVELS.get(hit.level, "low"),
                    detection="sigma",
                    rule_id=hit.rule_id if hit.rule_id != "N/A" else None,
                    techniques=hit.techniques,
                    tactics=hit.tactics,
                    status=hit.status,
                )
            )
        for technique in self._fallback:
            if FALLBACK_PREDICATES[technique](event.parsed):
                title, severity = FALLBACK_INFO[technique]
                found.append(
                    Detection(
                        key=f"fallback:{technique}",
                        rule_title=title,
                        rule_file=None,
                        technique_id=technique,
                        technique_name=TECHNIQUE_NAMES.get(technique),
                        severity=severity,
                        detection="fallback",
                        techniques=(technique,),
                    )
                )
        return found

    # --- alerts ------------------------------------------------------------------

    async def handle(self, event: NormalizedEvent, _out: LogOut | None = None) -> None:
        """Called by the pipeline after each event is saved and announced.

        Detections are grouped by correlation key first: two rules for the same technique
        firing on one event add one event to one alert, with both rules in its rule_hits.
        """
        if self._anomaly is not None:
            self._recent.setdefault(event.host, deque(maxlen=RECENT_EVENTS_PER_HOST)).append(WindowEvent.of(event))
        groups: dict[str, list[Detection]] = {}
        for d in self.detect(event):
            groups.setdefault(correlation_key(d), []).append(d)
        if not groups:
            return
        score = self.anomaly_score(event)
        alerts: list[AlertOut] = []
        async with self._lock:  # in-process: two overlapping streams must not both open the same alert
            for key, detections in groups.items():
                alert = await run_in_threadpool(self._record, event, key, detections, score)
                self._hub.publish("alert", alert)
                alerts.append(alert)
        for alert in alerts:
            if self._on_alert is not None:
                try:
                    await self._on_alert(alert)
                except Exception:  # never let it stop the stream
                    log.exception("on_alert failed for alert %s", alert.id)

    def anomaly_score(self, event: NormalizedEvent) -> float | None:
        """Tier 2: Isolation Forest score (0-1) of the host's window ending at this event, if a model is loaded."""
        if self._anomaly is None:
            return None
        window = window_at(self._recent.get(event.host, ()), event_time(event), self._anomaly.window_seconds)
        return round(self._anomaly.score_window(window), 4)

    def _find_open(self, db: Session, host: str, key: str, at: datetime) -> Alert | None:
        """The alert this hit belongs to: same host and key, not closed, a hit within the window, span cap kept."""
        candidate = db.scalars(
            select(Alert)
            .where(
                Alert.host == host,
                Alert.correlation_key == key,
                Alert.status != "closed",
                Alert.last_seen >= at - self._window,
                Alert.first_seen <= at + self._window,  # events can arrive out of order (ingest keeps their own time)
            )
            .order_by(Alert.last_seen.desc())
            .limit(1)
        ).first()
        if candidate is None:
            return None
        span = max(candidate.last_seen, at) - min(candidate.first_seen, at)
        return candidate if span <= self._max_span else None

    def _record(
        self, event: NormalizedEvent, key: str, detections: list[Detection], anomaly_score: float | None = None
    ) -> AlertOut:
        """Open a new alert for (host, key), or add this event to the open one.

        ``anomaly_score`` is this event's Tier-2 window score; the alert keeps the highest one.
        """
        lead = max(detections, key=lambda d: _RANK[d.severity])  # the strongest rule names the alert
        with self._session_factory() as db:
            alert = self._find_open(db, event.host, key, event.timestamp)
            if alert is None:
                alert = Alert(
                    host=event.host,
                    correlation_key=key,
                    rule_title=lead.rule_title,
                    rule_file=lead.rule_file,
                    technique_id=lead.technique_id,
                    technique_name=lead.technique_name,
                    severity=lead.severity,
                    detection=lead.detection,
                    anomaly_score=anomaly_score,
                    status="new",
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    event_ids=[str(event.id)],
                    hit_count=1,
                    scenario=event.scenario,
                    rule_hits=[],
                    mitre_hints=[],
                )
                db.add(alert)
            else:
                alert.first_seen = min(alert.first_seen, event.timestamp)
                alert.last_seen = max(alert.last_seen, event.timestamp)
                alert.hit_count += 1
                if anomaly_score is not None:
                    alert.anomaly_score = max(alert.anomaly_score or 0.0, anomaly_score)
                if len(alert.event_ids) < MAX_EVENT_IDS:
                    alert.event_ids = [*alert.event_ids, str(event.id)]  # new list: JSONB change tracking
                if _RANK[lead.severity] > _RANK.get(alert.severity, 0):  # a stronger rule now names the alert
                    alert.severity = lead.severity
                    alert.rule_title, alert.rule_file = lead.rule_title, lead.rule_file
                    alert.technique_id, alert.technique_name = lead.technique_id, lead.technique_name
            rule_hits = list(alert.rule_hits)
            for d in detections:
                rule_hits = merge_rule_hit(rule_hits, d)
            alert.rule_hits = rule_hits
            alert.mitre_hints = mitre_hints_of(rule_hits)
            alert.detection = "sigma" if any(h["detection"] == "sigma" for h in rule_hits) else "fallback"
            db.flush()  # the alert id exists now
            db.execute(update(Log).where(Log.id == event.id, Log.alert_id.is_(None)).values(alert_id=alert.id))
            db.commit()
            db.refresh(alert)
            link = incident_links(db, [alert.id]).get(alert.id)  # later hits: it may have one
            return AlertOut.from_record(alert, *link) if link else AlertOut.from_record(alert)


MAX_STATE_EVENTS = 100  # of an alert's events, the newest this many travel in the graph state (hit_count has the total)


def watch(state: IncidentState, session_factory: "sessionmaker[Session] | None" = None) -> dict:
    """Graph node: hand the alert over. Loads it with its events, the Sigma hint and the parent chains of the processes involved."""
    alert_id = UUID(str(state["alert"]["id"]))
    with (session_factory or SessionLocal)() as db:
        rec = db.get(Alert, alert_id)
        if rec is None:
            raise LookupError(f"alert {alert_id} does not exist")
        alert = AlertOut.from_record(rec)
        rows = list(db.scalars(
            select(Log).where(Log.id.in_(alert.event_ids)).order_by(Log.timestamp.desc(), Log.id).limit(MAX_STATE_EVENTS)
        ))
        rows.reverse()  # oldest first, as they happened
        seen_in = {g: r for r in reversed(rows) if (g := context_service.acting_guid(r.parsed))}  # first event per process
        guids = list(dict.fromkeys(g for r in rows if (g := context_service.acting_guid(r.parsed))))
        chains = [context_service.parent_chain(db, g, seen_in[g]) for g in guids[: context_service.MAX_CHAINS]]
        events = [LogOut.from_record(r).model_dump(mode="json") for r in rows]
    related = [c.model_dump(mode="json") for c in chains if c.links]
    entry = _audit("alert_opened", {
        "alert_id": str(alert_id), "host": alert.host, "rule_title": alert.rule_title, "severity": alert.severity,
        "hits": alert.hit_count, "events": len(events), "chains": len(related), "anomaly_score": alert.anomaly_score,
    })
    return {
        "alert": alert.model_dump(mode="json"),
        "events": events,
        "sigma_hint": SigmaHint.from_alert(alert).model_dump(mode="json"),
        "related_events": _merge_related(list(state.get("related_events", [])), related),
        "audit": [*state.get("audit", []), entry],
    }


MAX_CONTEXT_REQUESTS = 2  # the Detective may ask for more context at most this often per incident


def _audit(event: str, details: dict) -> dict:
    return {"at": datetime.now(UTC).isoformat(), "actor": "watcher", "event": event, "details": details}


def _merge_related(existing: list[dict], new: list[dict]) -> list[dict]:
    """Add new events / chains, skipping ones already in the state (events by id, chains by ProcessGuid)."""
    def ident(item: dict) -> tuple[str, str]:
        return (item.get("kind", "event"), str(item.get("id") or item.get("process_guid")))

    seen = {ident(i) for i in existing}
    out = list(existing)
    for item in new:
        if ident(item) not in seen:
            seen.add(ident(item))
            out.append(item)
    return out


def resolve_context_query(raw: object, alert: dict) -> ContextQuery:
    """Validate the Detective's ``context_query`` (never trusted as is) and fill gaps from the alert.

    No host given (and not ``all_hosts``): the alert's host. No ``around``: the alert's last_seen.
    """
    if not isinstance(raw, dict):
        raise ValueError(f"context_query must be an object, got {type(raw).__name__}")
    data = dict(raw)
    if not data.get("host") and not data.get("all_hosts") and alert.get("host"):
        data["host"] = alert["host"]
    if data.get("around") is None and alert.get("last_seen"):
        data["around"] = alert["last_seen"]
    return ContextQuery.model_validate(data)


def fetch_context(
    state: IncidentState, session_factory: "sessionmaker[Session] | None" = None
) -> IncidentState:
    """Graph node: answer ``llm_verdict.context_query`` with past events and parent chains.

    Adds them to ``related_events`` (no duplicates), counts the request in
    ``context_requests`` and writes an audit entry, also when the query is refused.
    """
    used = state.get("context_requests", 0)
    raw = (state.get("llm_verdict") or {}).get("context_query")
    audit = list(state.get("audit", []))
    if used >= MAX_CONTEXT_REQUESTS:
        audit.append(_audit("context_refused", {"reason": "limit reached", "limit": MAX_CONTEXT_REQUESTS, "query": raw}))
        return {**state, "audit": audit}
    try:
        query = resolve_context_query(raw, state.get("alert") or {})
    except ValueError as exc:  # pydantic.ValidationError is a ValueError
        audit.append(_audit("context_invalid", {"query": raw, "error": str(exc)[:500]}))
        return {**state, "audit": audit, "context_requests": used + 1}  # still counts, so the loop ends

    with (session_factory or SessionLocal)() as db:
        result = context_service.fetch_context(db, query)
    found = [e.model_dump(mode="json") for e in result.events] + [c.model_dump(mode="json") for c in result.chains]
    audit.append(_audit("context_fetched", {
        "query": query.model_dump(mode="json", exclude_defaults=True),
        "total": result.total,
        "returned": len(result.events),
        "chains": [len(c.links) for c in result.chains],
        "summary": result.summary,
    }))
    return {
        **state,
        "related_events": _merge_related(list(state.get("related_events", [])), found),
        "context_requests": used + 1,
        "audit": audit,
    }
