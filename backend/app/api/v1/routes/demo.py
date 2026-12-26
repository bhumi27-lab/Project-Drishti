"""/demo routes (docs/PROJECT_PLAN.md 7.5): put the server back to a clean state between demo runs."""

from fastapi import APIRouter, Depends, HTTPException
from starlette.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.db.session import SessionLocal
from app.schemas.demo import ResetOut, ResetRequest
from app.services.event_pipeline import EventPipeline, get_event_pipeline
from app.services.investigation_queue import get_investigation_queue
from app.services.replay_service import ReplayService, get_replay_service
from app.services.reset_service import ResetRefused, check_reset_allowed, reset_demo_data

router = APIRouter(prefix="/demo", tags=["demo"])


@router.post("/reset", response_model=ResetOut)
async def reset(body: ResetRequest, replay: ReplayService = Depends(get_replay_service),
                pipeline: EventPipeline = Depends(get_event_pipeline)) -> ResetOut:
    """Delete logs, alerts, investigations, actions, approvals and blocks. Stops any replay first. The audit log is kept.

    409 if not allowed: mitigation is not simulated, or an investigation is running.
    """
    try:
        check_reset_allowed()  # before the replay is stopped
        await replay.reset()  # or new events would arrive while the tables are emptied
        out = await run_in_threadpool(reset_demo_data, SessionLocal)
    except ResetRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    if get_settings().AUTO_INVESTIGATE:
        get_investigation_queue().clear()
    pipeline.reset()  # the Watcher's memory of recent events
    return out
