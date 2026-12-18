"""/settings (docs/PROJECT_PLAN.md 7.5): what the gate and the Bouncer run with, and changing it from the dashboard."""

from fastapi import APIRouter, HTTPException

from app.db.session import SessionLocal
from app.schemas.settings import SettingsOut, SettingsUpdate
from app.services.runtime_settings import SettingRefused, settings_out, update_settings

router = APIRouter(prefix="/settings", tags=["settings"])


@router.get("", response_model=SettingsOut)
def read_settings() -> SettingsOut:
    return settings_out()


@router.put("", response_model=SettingsOut)
def change_settings(body: SettingsUpdate) -> SettingsOut:
    """Send only what changes. Applies to incidents decided from now on, until the server restarts (``.env`` holds the defaults).

    409 if not allowed: "real" while the server runs ``MITIGATION_MODE=simulated``, or a threshold below the dismiss threshold.
    """
    try:
        return update_settings(body, SessionLocal)
    except SettingRefused as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
