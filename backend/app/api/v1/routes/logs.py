"""/logs routes (see docs/PROJECT_PLAN.md section 7.5)."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.ingest import IngestRequest, IngestResult
from app.schemas.log import LogOut, LogPage
from app.services.event_pipeline import EventPipeline, get_event_pipeline
from app.services.ingest_service import DuplicateEvents, IngestError, ingest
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


@router.post("/ingest", response_model=IngestResult, status_code=201)
async def ingest_logs(body: IngestRequest, pipeline: EventPipeline = Depends(get_event_pipeline)) -> IngestResult:
    """Ingest a batch (up to 500) as NormalizedEvent JSON or raw Sysmon XML.

    Each event is stored, broadcast on the WebSocket and checked by the Watcher, exactly like a replayed one.
    The batch is validated first: if anything is wrong nothing is stored (422, or 409 for an id already stored).
    """
    try:
        return await ingest(pipeline, body)
    except DuplicateEvents as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except IngestError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
