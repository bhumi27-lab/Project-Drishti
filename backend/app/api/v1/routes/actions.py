"""/actions (docs/PROJECT_PLAN.md 7.5): the mitigation history."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.action import ActionOut
from app.services.incident_views import list_actions

router = APIRouter(prefix="/actions", tags=["actions"])


@router.get("", response_model=list[ActionOut])
def get_actions(limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)) -> list[ActionOut]:
    """Every mitigation attempt, refused ones included (``success`` false), newest first."""
    return list_actions(db, limit=limit)
