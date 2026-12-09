"""/logs routes (see docs/PROJECT_PLAN.md section 7.5)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.log import LogOut, LogPage
from app.services.log_service import list_logs

router = APIRouter(prefix="/logs", tags=["logs"])


@router.get("", response_model=LogPage)
def get_logs(
    q: str | None = Query(None, description="Search host, process, command line, user, IPs"),
    host: str | None = None,
    event_id: int | None = Query(None, ge=0, description="Sysmon EventID"),
    scenario: str | None = None,
    alert_id: UUID | None = None,
    limit: int = Query(300, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> LogPage:
    """Stored events, newest first."""
    rows, total = list_logs(db, q=q or None, host=host, event_id=event_id, scenario=scenario, alert_id=alert_id, limit=limit)
    return LogPage(items=[LogOut.from_record(r) for r in rows], total=total)
