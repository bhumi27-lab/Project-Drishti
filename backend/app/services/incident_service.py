"""Incident lifecycle: open one for an alert, run it through the graph, resume it after a review.

The graph's checkpoint is the truth while an incident is in progress; the
``investigations`` row is the readable copy the API lists, refreshed after every step.
The row id is also the graph's thread id.

Every move is also announced on the WebSocket (``/api/v1/ws/events``), after it is
committed: ``stage_change`` when the stage changes (``from`` None when the incident is
opened, ``closed`` at the end), ``approval_needed`` when it pauses for a person and
``incident_closed`` when it ends. Announcing is best effort: it never stops the incident.
"""

import logging

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from langgraph.types import Command, StateSnapshot
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, sessionmaker

from app.db.investigation_models import Approval, Investigation
from app.db.live_models import Alert
from app.agents.human_review import waiting_reason
from app.mitigation.planner import process_id_of
from app.orchestration.state import new_incident_state
from app.schemas.approval import Review
from app.services.audit_service import record, record_trail
from app.services.event_hub import EventHub
from app.schemas.incident import IncidentOut, IncidentStatus, ProposedActionOut, Stage, StageChange

log = logging.getLogger(__name__)

# What the dashboard shows while a node is the next one to run.
STAGE_OF_NODE: dict[str, Stage] = {
    "watcher": "watcher",
    "fetch_context": "watcher",
    "detective": "detective",
    "gate": "gate",
    "dismiss": "gate",
    "bouncer": "bouncer",
    "request_review": "human",
    "human_review": "human",
}
_REVIEWED: dict[str, IncidentStatus] = {"approve": "approved", "confirm": "approved", "reject": "rejected", "escalate": "escalated"}


class NotAwaitingReview(Exception):
    """The incident is not paused for a person (still running, or already closed)."""


class IncidentBusy(Exception):
    """Another request or worker is working on this incident right now."""


def _proposed_action(rec: Investigation) -> ProposedActionOut | None:
    if not rec.proposed_action:
        return None
    out = ProposedActionOut.model_validate(rec.proposed_action)  # type, target and the image the planner recorded
    if out.type == "kill_process" and (guid := rec.proposed_action.get("process_guid")):
        out.process_id = process_id_of((rec.state or {}).get("events") or [], guid)
    return out


def lock_key(incident_id: uuid.UUID) -> str:
    """Names the advisory lock held while someone works on an incident."""
    return f"investigation:{incident_id}"


class IncidentGone(LookupError):
    """The incident is no longer in the database (the demo data was reset)."""


def incident_out(rec: Investigation, host: str) -> IncidentOut:
    return IncidentOut(
        id=str(rec.id), alert_id=str(rec.alert_id), host=host, summary=rec.summary, severity=rec.severity,  # type: ignore[arg-type]
        stage=rec.stage, technique_id=rec.technique_id, technique_name=rec.technique_name,  # type: ignore[arg-type]
        confidence=rec.confidence, decision=rec.decision, status=rec.status,  # type: ignore[arg-type]
        proposed_action=_proposed_action(rec),
        created_at=rec.created_at, closed_at=rec.closed_at,
        reason=waiting_reason(rec.state or {}) if rec.stage == "human" else None,
    )


def _storable(value: Any) -> Any:
    """JSON without NUL characters, which JSONB refuses (an LLM can write them into its reasoning)."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_storable(k): _storable(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_storable(v) for v in value]
    return value


def is_waiting(snap: StateSnapshot) -> bool:
    return bool(snap.interrupts)


def outcome_of(values: dict[str, Any]) -> IncidentStatus:
    """How a finished incident ended. A person's decision wins over the gate's."""
    review = values.get("review") or {}
    if review:
        return _REVIEWED[review["decision"]]
    return "blocked" if values.get("decision") == "auto" else "dismissed"


class IncidentService:
    def __init__(self, session_factory: "sessionmaker[Session]", graph: Any, hub: EventHub | None = None) -> None:
        self._session_factory = session_factory
        self._graph = graph
        self._hub = hub  # None: nothing is announced (most tests)

    def _announce(self, event_type: str, data: IncidentOut | StageChange) -> None:
        if self._hub is None:
            return
        try:
            self._hub.publish(event_type, data)
        except Exception:  # the incident has moved on whether or not anyone hears about it
            log.exception("could not announce %s for incident %s", event_type, getattr(data, "id", None) or getattr(data, "incident_id", None))

    def _announce_move(self, before: Stage | None, out: IncidentOut) -> None:
        if out.stage != before:
            self._announce("stage_change", StageChange(incident_id=out.id, from_=before, to=out.stage, at=datetime.now(UTC), incident=out))

    @staticmethod
    def _config(incident_id: uuid.UUID) -> dict[str, Any]:
        return {"configurable": {"thread_id": str(incident_id)}}

    def snapshot(self, incident_id: uuid.UUID) -> StateSnapshot:
        """The graph's own view: current values and what runs next."""
        return self._graph.get_state(self._config(incident_id))

    def open(self, alert_id: uuid.UUID) -> uuid.UUID:
        """The incident for this alert, created if there is none yet (one per alert, also under a race)."""
        with self._session_factory() as db:
            alert = db.get(Alert, alert_id)
            if alert is None:
                raise LookupError(f"alert {alert_id} does not exist")
            new_id = db.scalar(
                insert(Investigation)
                .values(id=uuid.uuid4(), alert_id=alert.id, stage="watcher", status="open", severity=alert.severity,
                        summary=f"{alert.rule_title} on {alert.host}", technique_id=alert.technique_id,
                        technique_name=alert.technique_name)
                .on_conflict_do_nothing(index_elements=["alert_id"])
                .returning(Investigation.id)
            )
            if alert.status == "new":
                alert.status = "investigating"
            db.commit()
            if new_id is not None:
                self._announce_opened(db, new_id)
                return new_id
            return db.scalars(select(Investigation.id).where(Investigation.alert_id == alert_id)).one()

    def _announce_opened(self, db: Session, incident_id: uuid.UUID) -> None:
        if self._hub is not None:
            rec = db.get_one(Investigation, incident_id)
            self._announce_move(None, incident_out(rec, db.get_one(Alert, rec.alert_id).host))

    def open_new(self, alert_id: uuid.UUID) -> uuid.UUID | None:
        """Like ``open``, but only if the alert had no incident yet: the new id, or None. Never two for one alert."""
        with self._session_factory() as db:
            alert = db.get(Alert, alert_id)
            if alert is None:
                raise LookupError(f"alert {alert_id} does not exist")
            new_id = db.scalar(
                insert(Investigation)
                .values(id=uuid.uuid4(), alert_id=alert.id, stage="watcher", status="open", severity=alert.severity,
                        summary=f"{alert.rule_title} on {alert.host}", technique_id=alert.technique_id,
                        technique_name=alert.technique_name)
                .on_conflict_do_nothing(index_elements=["alert_id"])
                .returning(Investigation.id)
            )
            if new_id is not None:
                if alert.status == "new":
                    alert.status = "investigating"
                record(db, "orchestrator", "queued", investigation_id=new_id, input_summary=f"alert {alert.id}: {alert.rule_title} on {alert.host}",
                       result="investigation opened automatically")
            db.commit()
            if new_id is not None:
                self._announce_opened(db, new_id)
            return new_id

    def unfinished(self) -> list[uuid.UUID]:
        """Incidents that were queued or cut off mid-run (not the ones waiting for a person), oldest first."""
        with self._session_factory() as db:
            return list(db.scalars(
                select(Investigation.id)
                .where(Investigation.closed_at.is_(None), Investigation.stage != "human")
                .order_by(Investigation.created_at)
            ))

    def hand_to_human(self, incident_id: uuid.UUID, reason: str) -> StateSnapshot:
        """When a run fails: stop where it is and let a person decide, with the reason on record.

        Nothing is executed on the way: the graph goes from the Detective straight to the review.
        """
        with self._exclusive(incident_id):
            return self._hand_to_human(incident_id, reason)

    def _hand_to_human(self, incident_id: uuid.UUID, reason: str) -> StateSnapshot:
        snap = self.snapshot(incident_id)
        if is_waiting(snap) or (snap.values and not snap.next):
            return self._sync(incident_id)
        values = dict(snap.values)
        if not values:
            with self._session_factory() as db:
                rec = db.get_one(Investigation, incident_id)
                values = dict(new_incident_state(str(incident_id), {"id": str(rec.alert_id)}, [], {}))
        entry = {"at": datetime.now(UTC).isoformat(), "actor": "orchestrator", "event": "run_failed", "details": {"reason": reason}}
        update = {**values, "llm_verdict": {**(values.get("llm_verdict") or {}), "route": "human", "reason": reason},
                  "decision": "human", "audit": [*values.get("audit", []), entry]}
        self._graph.update_state(self._config(incident_id), update, as_node="detective")
        return self._advance(incident_id, None)

    @contextmanager
    def _exclusive(self, incident_id: uuid.UUID) -> Iterator[None]:
        """One worker or request per incident at a time, also across processes (a PostgreSQL advisory lock).

        The lock belongs to the connection, so a process that dies releases it.
        """
        key = {"k": lock_key(incident_id)}
        with self._session_factory() as db:
            conn = db.connection(execution_options={"isolation_level": "AUTOCOMMIT"})  # no transaction held open meanwhile
            if not conn.execute(text("SELECT pg_try_advisory_lock(hashtextextended(:k, 0))"), key).scalar():
                raise IncidentBusy(f"incident {incident_id} is being worked on")
            try:
                yield
            finally:
                conn.execute(text("SELECT pg_advisory_unlock(hashtextextended(:k, 0))"), key)

    def run(self, incident_id: uuid.UUID) -> StateSnapshot:
        """Run until it ends or pauses for a person.

        Also picks up an incident that was cut off mid-run, at the step it had reached.
        Does nothing to one that is already waiting or finished. ``IncidentBusy`` if someone else is on it.
        """
        with self._exclusive(incident_id):
            return self._run(incident_id)

    def _run(self, incident_id: uuid.UUID) -> StateSnapshot:
        snap = self.snapshot(incident_id)
        if not snap.values:
            with self._session_factory() as db:
                rec = db.get(Investigation, incident_id)
                if rec is None:
                    raise IncidentGone(f"incident {incident_id} does not exist")
                start = new_incident_state(str(incident_id), {"id": str(rec.alert_id)}, [], {})
            return self._advance(incident_id, start)
        if is_waiting(snap) or not snap.next:
            return self._sync(incident_id)
        return self._advance(incident_id, None)

    def resume(self, incident_id: uuid.UUID, review: Review) -> StateSnapshot:
        """Give the paused graph the analyst's decision and run it on (to the end, or back to a person if the action is refused).

        The decision is stored in ``approvals``. ``NotAwaitingReview`` if it is not paused, ``IncidentBusy`` if
        another decision on it is being made this moment.
        """
        with self._session_factory() as db:
            if db.get(Investigation, incident_id) is None:
                raise LookupError(f"incident {incident_id} does not exist")
        with self._exclusive(incident_id):
            if not is_waiting(self.snapshot(incident_id)):
                raise NotAwaitingReview(f"incident {incident_id} is not waiting for a review")
            snap = self._advance(incident_id, Command(resume=review.model_dump(mode="json")))
            with self._session_factory() as db:
                db.add(Approval(investigation_id=incident_id, analyst=review.analyst, decision=review.decision, comment=review.comment))
                db.commit()
            return snap

    def pending(self) -> list[IncidentOut]:
        """Incidents waiting for a person, oldest first (they have waited longest)."""
        with self._session_factory() as db:
            rows = db.execute(
                select(Investigation, Alert.host)
                .join(Alert, Alert.id == Investigation.alert_id)
                .where(Investigation.stage == "human", Investigation.closed_at.is_(None))
                .order_by(Investigation.updated_at, Investigation.id)
            ).all()
            return [incident_out(rec, host) for rec, host in rows]

    def get(self, incident_id: uuid.UUID) -> IncidentOut:
        with self._session_factory() as db:
            row = db.execute(select(Investigation, Alert.host).join(Alert, Alert.id == Investigation.alert_id)
                             .where(Investigation.id == incident_id)).first()
            if row is None:
                raise LookupError(f"incident {incident_id} does not exist")
            return incident_out(row[0], row[1])

    def _advance(self, incident_id: uuid.UUID, graph_input: Any) -> StateSnapshot:
        # durability="sync": a step is on disk before the next one starts
        for _ in self._graph.stream(graph_input, self._config(incident_id), stream_mode="updates", durability="sync"):
            self._sync(incident_id)
        snap = self._sync(incident_id)
        if is_waiting(snap) and self._hub is not None:  # this run ended in a pause: a person is needed (again)
            self._announce("approval_needed", self.get(incident_id))
        return snap

    def _sync(self, incident_id: uuid.UUID) -> StateSnapshot:
        """Copy the graph's state to the ``investigations`` row."""
        snap = self.snapshot(incident_id)
        values = _storable(snap.values)
        verdict = values.get("llm_verdict") or {}
        finished = not snap.next
        with self._session_factory() as db:
            rec = db.get_one(Investigation, incident_id)
            before: Stage = rec.stage  # type: ignore[assignment]
            record_trail(db, incident_id, values.get("audit") or [])  # every step on the record, once
            rec.state = values
            rec.stage = "closed" if finished else STAGE_OF_NODE[snap.next[0]]
            if verdict.get("technique_id"):
                rec.technique_id, rec.technique_name = verdict["technique_id"], verdict["technique_name"]
            rec.proposed_action = values.get("action")
            if values.get("confidence_breakdown"):  # the gate has scored it
                rec.confidence, rec.confidence_breakdown = values["confidence"], values["confidence_breakdown"]
            if finished or is_waiting(snap) or rec.stage == "bouncer":  # decided; before that the state only holds a default
                rec.decision = values["decision"]
            closing = finished and rec.closed_at is None
            if closing:
                rec.status = outcome_of(values)
                rec.closed_at = datetime.now(UTC)
                db.get_one(Alert, rec.alert_id).status = "closed"
            db.commit()
            if self._hub is not None and (rec.stage != before or closing):
                out = incident_out(rec, db.get_one(Alert, rec.alert_id).host)
                self._announce_move(before, out)
                if closing:
                    self._announce("incident_closed", out)
        return snap


@lru_cache(maxsize=1)
def get_incident_service() -> IncidentService:
    """The app's service: the full graph with its checkpoints in PostgreSQL."""
    from app.db.session import SessionLocal
    from app.orchestration.checkpointer import get_checkpointer
    from app.orchestration.graph import default_graph

    from app.services.event_hub import get_hub

    return IncidentService(SessionLocal, default_graph(get_checkpointer(), SessionLocal), get_hub())
