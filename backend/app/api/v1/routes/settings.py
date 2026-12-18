"""/settings (docs/PROJECT_PLAN.md 7.5): what the gate and the Bouncer run with. Changing them comes in Phase 7 item 5."""

from fastapi import APIRouter

from app.core.config import get_settings
from app.schemas.settings import SettingsOut

router = APIRouter(prefix="/settings", tags=["settings"])


@router.get("", response_model=SettingsOut)
def read_settings() -> SettingsOut:
    s = get_settings()
    return SettingsOut(confidence_threshold=s.CONFIDENCE_THRESHOLD, mitigation_mode=s.MITIGATION_MODE)
