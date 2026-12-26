"""What the dashboard reads: incident lists and detail, the action history, the dashboard numbers.

Read only. ``IncidentService`` runs the graph and keeps the ``investigations`` rows up to date;
this module turns those rows, the graph state they hold and the child tables into API shapes.
Pieces of stored state that no longer fit their schema are left out (and logged), never a 500.
"""

import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from pydantic import BaseModel, TypeAdapter, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.investigation_models import Action, Approval, AuditLog, ContextRequest, Investigation
from app.db.live_models import Alert, Log
from app.schemas.action import ActionOut
from app.schemas.alert import AlertOut
from app.schemas.approval import ApprovalOut
from app.schemas.audit import AuditOut
from app.schemas.context import ContextRequestOut
from app.schemas.gate import GateBreakdown
from app.schemas.incident import IncidentOut, IncidentStatus
from app.schemas.incident_detail import IncidentDetailOut, MitreMatchOut, RelatedEvent
from app.schemas.stats import HourlyCount, StageCount, StatsOut
from app.schemas.verdict import VerdictOut
from app.services.incident_service import incident_out

log = logging.getLogger(__name__)
M = TypeVar("M", bound=BaseModel)
_related = TypeAdapter(RelatedEvent)


def _valid(model: type[M], value: Any, what: str, incident_id: uuid.UUID) -> M | None:
    try:
        return model.model_validate(value)
    except ValidationError as exc:
        log.warning("incident %s: stored %s does not fit the schema, left out: %s", incident_id, what, exc.errors()[:3])
        return None


def list_incidents(db: Session, status: IncidentStatus | None = None, limit: int = 200) -> list[IncidentOut]:
    """Newest first."""
    stmt = select(Investigation, Alert.host).join(Alert, Alert.id == Investigation.alert_id)
    if status:
        stmt = stmt.where(Investigation.status == status)
    rows = db.execute(stmt.order_by(Investigation.created_at.desc(), Investigation.id).limit(limit)).all()
    return [incident_out(rec, host) for rec, host in rows]


def incident_detail(db: Session, incident_id: uuid.UUID) -> IncidentDetailOut:
    """``LookupError`` if there is no such incident."""
    row = db.execute(select(Investigation, Alert).join(Alert, Alert.id == Investigation.alert_id).where(Investigation.id == incident_id)).first()
    if row is None:
        raise LookupError(f"incident {incident_id} does not exist")
    rec, alert = row
    state: dict[str, Any] = rec.state or {}
    verdict = state.get("llm_verdict") or {}
    related = []
    for item in state.get("related_events") or []:
        try:
            related.append(_related.validate_python(item))
        except ValidationError:
            log.warning("incident %s: a related event does not fit the schema, left out", incident_id)
    matches = [m for m in (_valid(MitreMatchOut, x, "MITRE match", incident_id) for x in state.get("mitre_matches") or []) if m]
    return IncidentDetailOut(
        **incident_out(rec, alert.host).model_dump(),
        alert=AlertOut.from_record(alert, incident_id=rec.id, awaiting_approval=rec.stage == "human" and rec.closed_at is None),
        verdict=_valid(VerdictOut, verdict, "verdict", incident_id) if "route" in verdict else None,
        mitre_matches=matches,
        confidence_breakdown=_valid(GateBreakdown, rec.confidence_breakdown, "breakdown", incident_id) if rec.confidence_breakdown else None,
        context_requests=[
            ContextRequestOut(id=str(c.id), incident_id=str(c.investigation_id), requested_by=c.requested_by, query=c.query,
                              result_summary=c.result_summary, created_at=c.created_at)
            for c in db.scalars(select(ContextRequest).where(ContextRequest.investigation_id == incident_id).order_by(ContextRequest.created_at))
        ],
        related_events=related,
        actions=[_action_out(a) for a in db.scalars(select(Action).where(Action.investigation_id == incident_id).order_by(Action.created_at))],
        approvals=[
            ApprovalOut(id=str(a.id), incident_id=str(a.investigation_id), analyst=a.analyst, decision=a.decision,  # type: ignore[arg-type]
                        comment=a.comment, created_at=a.created_at)
            for a in db.scalars(select(Approval).where(Approval.investigation_id == incident_id).order_by(Approval.created_at))
        ],
        audit=[
            AuditOut(id=a.id, incident_id=str(a.investigation_id), seq=a.seq, actor=a.actor, event=a.event, input_summary=a.input_summary,
                     result=a.result, details=a.details or {}, created_at=a.created_at)
            for a in db.scalars(select(AuditLog).where(AuditLog.investigation_id == incident_id).order_by(AuditLog.id))
        ],
    )


def _action_out(a: Action) -> ActionOut:
    return ActionOut(id=str(a.id), incident_id=str(a.investigation_id), type=a.type, target=a.target, mode=a.mode,  # type: ignore[arg-type]
                     executed_by=a.executed_by, success=a.success, detail=a.detail, created_at=a.created_at)  # type: ignore[arg-type]


def list_actions(db: Session, limit: int = 200) -> list[ActionOut]:
    """Every mitigation attempt, refused ones included, newest first."""
    return [_action_out(a) for a in db.scalars(select(Action).order_by(Action.created_at.desc(), Action.id).limit(limit))]


def window_start(now: datetime, tz_offset_minutes: int) -> datetime:
    """Start of the oldest of the 24 hourly buckets on the viewer's clock (the current hour and the 23 before).

    ``tz_offset_minutes`` is JavaScript's ``Date.getTimezoneOffset()``: UTC minus local, e.g. -330 in India.
    """
    shift = timedelta(minutes=tz_offset_minutes)
    local_hour = (now - shift).replace(minute=0, second=0, microsecond=0)
    return local_hour + shift - timedelta(hours=23)


def stats(db: Session, now: datetime | None = None, tz_offset_minutes: int = 0) -> StatsOut:
    """The dashboard tiles, pipeline strip and chart. "Last 24 h" = the chart's 24 buckets, so they always agree."""
    now = now or datetime.now(UTC)
    since = window_start(now, tz_offset_minutes)
    inv = Investigation
    recent = inv.created_at >= since
    count = lambda *where: db.scalar(select(func.count()).select_from(inv).where(*where)) or 0  # noqa: E731
    active = lambda stage: count(inv.stage == stage, inv.closed_at.is_(None))  # noqa: E731

    threats = list(db.scalars(select(inv.created_at).where(recent, inv.status != "dismissed")))
    return StatsOut(
        logs_processed=db.scalar(select(func.count()).select_from(Log).where(Log.timestamp >= since)) or 0,
        threats_detected=len(threats),
        auto_blocked=count(recent, inv.decision == "auto"),
        awaiting_approval=active("human"),
        pipeline={
            "watcher": StageCount(processed=db.scalar(select(func.count()).select_from(Alert).where(Alert.created_at >= since)) or 0,
                                  active=active("watcher")),
            "detective": StageCount(processed=count(recent, inv.state["llm_verdict"].has_key("route")), active=active("detective")),
            "gate": StageCount(processed=count(recent, inv.confidence_breakdown.is_not(None)), active=active("gate")),
            "bouncer": StageCount(processed=db.scalar(select(func.count()).select_from(Action).where(Action.created_at >= since)) or 0,
                                  active=active("bouncer")),
            "human": StageCount(processed=count(recent, inv.decision == "human"), active=active("human")),
        },
        threats_24h=[
            HourlyCount(hour=start, count=sum(1 for t in threats if start <= t < start + timedelta(hours=1)))
            for start in (since + timedelta(hours=k) for k in range(24))
        ],
    )
