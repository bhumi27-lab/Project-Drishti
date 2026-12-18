"""/stats (docs/PROJECT_PLAN.md 7.5): dashboard tiles, pipeline strip and chart."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.stats import StatsOut
from app.services.incident_views import stats

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get("", response_model=StatsOut)
def get_stats(
    tz_offset_minutes: int = Query(0, ge=-14 * 60, le=14 * 60, description="The viewer's Date.getTimezoneOffset(), so the hours match their clock"),
    db: Session = Depends(get_db),
) -> StatsOut:
    """Counts for the last 24 hourly buckets (the current hour and the 23 before)."""
    return stats(db, tz_offset_minutes=tz_offset_minutes)
