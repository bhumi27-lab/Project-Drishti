"""All /api/v1 routes."""

from fastapi import APIRouter

from app.api.v1.routes import alerts, approvals, logs, replay, websocket

api_router = APIRouter()
api_router.include_router(alerts.router)
api_router.include_router(approvals.router)
api_router.include_router(logs.router)
api_router.include_router(replay.router)
api_router.include_router(websocket.router)
