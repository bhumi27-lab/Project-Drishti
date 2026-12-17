"""/approvals routes (docs/PROJECT_PLAN.md 7.5): the incidents waiting for a person, and their decision."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from app.schemas.approval import ApprovalRequest, Review
from app.schemas.incident import IncidentOut
from app.services.incident_service import IncidentBusy, IncidentService, NotAwaitingReview, get_incident_service

router = APIRouter(prefix="/approvals", tags=["approvals"])


@router.get("", response_model=list[IncidentOut])
def pending_approvals(service: IncidentService = Depends(get_incident_service)) -> list[IncidentOut]:
    """Incidents paused for a person, longest waiting first. ``reason`` says why each one is here."""
    return service.pending()


@router.post("/{incident_id}", response_model=IncidentOut)
def decide(incident_id: UUID, body: ApprovalRequest, service: IncidentService = Depends(get_incident_service)) -> IncidentOut:
    """Approve, reject or escalate. Resumes the paused graph: an approval goes to the Bouncer at once.

    The answer is the incident afterwards. Usually closed; back at ``human`` if the Bouncer refused the action.
    """
    try:
        service.resume(incident_id, Review.model_validate(body.model_dump()))
        return service.get(incident_id)
    except LookupError:
        raise HTTPException(status_code=404, detail="incident not found") from None
    except NotAwaitingReview:
        raise HTTPException(status_code=409, detail="this incident is not waiting for a decision (already decided, or still running)") from None
    except IncidentBusy:
        raise HTTPException(status_code=409, detail="this incident is being decided right now; reload and try again") from None
