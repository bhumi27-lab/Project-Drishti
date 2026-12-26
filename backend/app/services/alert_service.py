"""Search stored alerts (the ``alerts`` table)."""

import uuid
from typing import NamedTuple

from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.orm import Session

from app.db.investigation_models import Investigation
from app.db.live_models import Alert


def _paused_for_a_person() -> tuple[ColumnElement[bool], ColumnElement[bool]]:
    """An investigation that waits for an analyst."""
    return Investigation.stage == "human", Investigation.closed_at.is_(None)


class IncidentLink(NamedTuple):
    incident_id: uuid.UUID
    awaiting_approval: bool


def list_alerts(
    db: Session,
    *,
    severity: list[str] | None = None,
    status: str | None = None,
    host: str | None = None,
    technique: str | None = None,
    detection: str | None = None,
    limit: int = 200,
) -> list[Alert]:
    """Newest first (by when the alert was last updated). ``host`` matches part of the name."""
    stmt = select(Alert)
    if severity:
        stmt = stmt.where(Alert.severity.in_(severity))
    if status:  # "awaiting_approval" is the investigation's doing, so it is filtered on the investigation
        waiting = select(Investigation.id).where(Investigation.alert_id == Alert.id, *_paused_for_a_person()).exists()
        stmt = stmt.where(waiting) if status == "awaiting_approval" else stmt.where(Alert.status == status, ~waiting)
    if host:
        stmt = stmt.where(func.lower(Alert.host).contains(host.lower(), autoescape=True))
    if technique:
        stmt = stmt.where(Alert.technique_id == technique)
    if detection:
        stmt = stmt.where(Alert.detection == detection)
    return list(db.scalars(stmt.order_by(Alert.last_seen.desc(), Alert.id).limit(limit)).all())


def incident_links(db: Session, alert_ids: list[uuid.UUID]) -> dict[uuid.UUID, IncidentLink]:
    """alert id -> its investigation, for the alerts that have one (at most one each)."""
    if not alert_ids:
        return {}
    waiting = and_(*_paused_for_a_person()).label("waiting")
    rows = db.execute(select(Investigation.alert_id, Investigation.id, waiting).where(Investigation.alert_id.in_(alert_ids)))
    return {alert_id: IncidentLink(incident_id, paused) for alert_id, incident_id, paused in rows}
