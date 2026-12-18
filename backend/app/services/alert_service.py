"""Search stored alerts (the ``alerts`` table)."""

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.investigation_models import Investigation
from app.db.live_models import Alert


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
    if status:
        stmt = stmt.where(Alert.status == status)
    if host:
        stmt = stmt.where(func.lower(Alert.host).contains(host.lower(), autoescape=True))
    if technique:
        stmt = stmt.where(Alert.technique_id == technique)
    if detection:
        stmt = stmt.where(Alert.detection == detection)
    return list(db.scalars(stmt.order_by(Alert.last_seen.desc(), Alert.id).limit(limit)).all())


def incident_ids(db: Session, alert_ids: list[uuid.UUID]) -> dict[uuid.UUID, uuid.UUID]:
    """alert id -> its investigation id, for the alerts that have one (at most one each)."""
    if not alert_ids:
        return {}
    rows = db.execute(select(Investigation.alert_id, Investigation.id).where(Investigation.alert_id.in_(alert_ids)))
    return {alert_id: incident_id for alert_id, incident_id in rows}
