"""All /api/v1 routes."""

from fastapi import APIRouter

from app.api.v1.routes import actions, alerts, approvals, demo, incidents, logs, replay, settings, stats, websocket

api_router = APIRouter()
api_router.include_router(actions.router)
api_router.include_router(alerts.router)
api_router.include_router(approvals.router)
api_router.include_router(demo.router)
api_router.include_router(incidents.router)
api_router.include_router(logs.router)
api_router.include_router(replay.router)
api_router.include_router(settings.router)
api_router.include_router(stats.router)
api_router.include_router(websocket.router)
