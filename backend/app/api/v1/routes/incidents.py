"""/incidents routes (docs/PROJECT_PLAN.md 7.5): investigations as listed, and one in full."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.incident import IncidentOut, IncidentStatus
from app.schemas.incident_detail import IncidentDetailOut
from app.services.incident_views import incident_detail, list_incidents

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=list[IncidentOut])
def get_incidents(status: IncidentStatus | None = None, limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)) -> list[IncidentOut]:
    """Investigations, newest first."""
    return list_incidents(db, status=status, limit=limit)


@router.get("/{incident_id}", response_model=IncidentDetailOut)
def get_incident(incident_id: UUID, db: Session = Depends(get_db)) -> IncidentDetailOut:
    """One investigation with its evidence, verdict, gate breakdown, actions, approvals and audit trail."""
    try:
        return incident_detail(db, incident_id)
    except LookupError:
        raise HTTPException(status_code=404, detail="incident not found") from None
