"""/replay routes: play recorded attacks as live traffic (docs/PROJECT_PLAN.md 7.5, 7.7)."""

from fastapi import APIRouter, Depends, HTTPException

from app.schemas.replay import ReplayRunOut, ReplayScenarioRequest, ScenarioInfo
from app.services.replay_service import ReplayDataError, ReplayService, ScenarioNotFound, get_replay_service

router = APIRouter(prefix="/replay", tags=["replay"])


@router.get("/scenarios", response_model=list[ScenarioInfo])
def list_scenarios(svc: ReplayService = Depends(get_replay_service)) -> list[ScenarioInfo]:
    """The attacks that can be replayed."""
    try:
        return svc.list_scenarios()
    except ReplayDataError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/scenario", response_model=ReplayRunOut, status_code=202)
async def run_scenario(body: ReplayScenarioRequest, svc: ReplayService = Depends(get_replay_service)) -> ReplayRunOut:
    """Start replaying one recorded attack now. Returns at once; events arrive over the WebSocket."""
    try:
        run = svc.start_scenario(body.scenario, body.speed, body.min_duration_seconds)
    except ScenarioNotFound:
        known = ", ".join(s.scenario for s in svc.list_scenarios())
        raise HTTPException(status_code=404, detail=f"unknown scenario '{body.scenario}'. Known: {known}") from None
    except ReplayDataError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return run.to_out()
