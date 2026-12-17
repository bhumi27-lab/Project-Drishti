"""Incident lifecycle: open one for an alert, run it through the graph, resume it after a review.

The graph's checkpoint is the truth while an incident is in progress; the
``investigations`` row is the readable copy the API lists, refreshed after every step.
The row id is also the graph's thread id.
"""

import uuid
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from langgraph.types import Command, StateSnapshot
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, sessionmaker

from app.db.investigation_models import Investigation
from app.db.live_models import Alert
from app.orchestration.state import new_incident_state
from app.schemas.approval import Review
from app.schemas.incident import IncidentStatus, Stage

# What the dashboard shows while a node is the next one to run.
STAGE_OF_NODE: dict[str, Stage] = {
    "watcher": "watcher",
    "fetch_context": "watcher",
    "detective": "detective",
    "gate": "gate",
    "dismiss": "gate",
    "bouncer": "bouncer",
    "human_review": "human",
}
_REVIEWED: dict[str, IncidentStatus] = {"approve": "approved", "reject": "rejected", "escalate": "escalated"}


class NotAwaitingReview(Exception):
    """The incident is not paused for a person (still running, or already closed)."""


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
    def __init__(self, session_factory: "sessionmaker[Session]", graph: Any) -> None:
        self._session_factory = session_factory
        self._graph = graph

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
            db.execute(
                insert(Investigation)
                .values(id=uuid.uuid4(), alert_id=alert.id, stage="watcher", status="open", severity=alert.severity,
                        summary=f"{alert.rule_title} on {alert.host}", technique_id=alert.technique_id,
                        technique_name=alert.technique_name)
                .on_conflict_do_nothing(index_elements=["alert_id"])
            )
            if alert.status == "new":
                alert.status = "investigating"
            db.commit()
            return db.scalars(select(Investigation.id).where(Investigation.alert_id == alert_id)).one()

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
            if new_id is not None and alert.status == "new":
                alert.status = "investigating"
            db.commit()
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

    def run(self, incident_id: uuid.UUID) -> StateSnapshot:
        """Run until it ends or pauses for a person.

        Also picks up an incident that was cut off mid-run, at the step it had reached.
        Does nothing to one that is already waiting or finished.
        """
        snap = self.snapshot(incident_id)
        if not snap.values:
            with self._session_factory() as db:
                rec = db.get(Investigation, incident_id)
                if rec is None:
                    raise LookupError(f"incident {incident_id} does not exist")
                start = new_incident_state(str(incident_id), {"id": str(rec.alert_id)}, [], {})
            return self._advance(incident_id, start)
        if is_waiting(snap) or not snap.next:
            return self._sync(incident_id)
        return self._advance(incident_id, None)

    def resume(self, incident_id: uuid.UUID, review: Review) -> StateSnapshot:
        """Give the paused graph the analyst's decision and run it to the end."""
        if not is_waiting(self.snapshot(incident_id)):
            raise NotAwaitingReview(f"incident {incident_id} is not waiting for a review")
        return self._advance(incident_id, Command(resume=review.model_dump(mode="json")))

    def _advance(self, incident_id: uuid.UUID, graph_input: Any) -> StateSnapshot:
        # durability="sync": a step is on disk before the next one starts
        for _ in self._graph.stream(graph_input, self._config(incident_id), stream_mode="updates", durability="sync"):
            self._sync(incident_id)
        return self._sync(incident_id)

    def _sync(self, incident_id: uuid.UUID) -> StateSnapshot:
        """Copy the graph's state to the ``investigations`` row."""
        snap = self.snapshot(incident_id)
        values = _storable(snap.values)
        verdict = values.get("llm_verdict") or {}
        finished = not snap.next
        with self._session_factory() as db:
            rec = db.get_one(Investigation, incident_id)
            rec.state = values
            rec.stage = "closed" if finished else STAGE_OF_NODE[snap.next[0]]
            if verdict.get("technique_id"):
                rec.technique_id, rec.technique_name = verdict["technique_id"], verdict["technique_name"]
            rec.proposed_action = values.get("action")
            if values.get("confidence_breakdown"):  # the gate has scored it
                rec.confidence, rec.confidence_breakdown = values["confidence"], values["confidence_breakdown"]
            if finished or is_waiting(snap) or rec.stage == "bouncer":  # decided; before that the state only holds a default
                rec.decision = values["decision"]
            if finished and rec.closed_at is None:
                rec.status = outcome_of(values)
                rec.closed_at = datetime.now(UTC)
                db.get_one(Alert, rec.alert_id).status = "closed"
            db.commit()
        return snap


@lru_cache(maxsize=1)
def get_incident_service() -> IncidentService:
    """The app's service: the full graph with its checkpoints in PostgreSQL."""
    from app.db.session import SessionLocal
    from app.orchestration.checkpointer import get_checkpointer
    from app.orchestration.graph import default_graph

    return IncidentService(SessionLocal, default_graph(get_checkpointer(), SessionLocal))
