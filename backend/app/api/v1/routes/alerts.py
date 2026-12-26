"""/alerts routes (see docs/PROJECT_PLAN.md section 7.5)."""

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.live_models import Alert
from app.db.session import get_db
from app.schemas.alert import AlertOut, AlertStatus, Severity
from app.services.alert_service import IncidentLink, incident_links, list_alerts

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _out(rec: Alert, link: IncidentLink | None) -> AlertOut:
    return AlertOut.from_record(rec, *link) if link else AlertOut.from_record(rec)


@router.get("", response_model=list[AlertOut])
def get_alerts(
    severity: list[Severity] | None = Query(None, description="Repeat to allow several"),
    status: AlertStatus | None = None,
    host: str | None = Query(None, description="Part of the host name"),
    technique: str | None = Query(None, description="ATT&CK technique id, e.g. T1003.001"),
    detection: Literal["sigma", "fallback"] | None = None,
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> list[AlertOut]:
    """Alerts raised by the Watcher, newest first."""
    rows = list_alerts(db, severity=severity, status=status, host=host or None, technique=technique, detection=detection, limit=limit)
    linked = incident_links(db, [r.id for r in rows])
    return [_out(r, linked.get(r.id)) for r in rows]


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: str, db: Session = Depends(get_db)) -> AlertOut:
    try:
        rec = db.get(Alert, UUID(alert_id))
    except ValueError:
        rec = None
    if rec is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return _out(rec, incident_links(db, [rec.id]).get(rec.id))
