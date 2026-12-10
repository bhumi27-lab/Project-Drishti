"""Runtime settings the dashboard can change (docs/PROJECT_PLAN.md 6.7). Models only."""

from pydantic import BaseModel, Field

from app.schemas.action import MitigationMode


class SettingsOut(BaseModel):
    confidence_threshold: float = Field(default=0.8, ge=0, le=1)
    mitigation_mode: MitigationMode = "simulated"  # "real" also needs MITIGATION_MODE=real on the server


class SettingsUpdate(BaseModel):
    """Body of PUT /settings: send only what changes."""

    confidence_threshold: float | None = Field(default=None, ge=0, le=1)
    mitigation_mode: MitigationMode | None = None
