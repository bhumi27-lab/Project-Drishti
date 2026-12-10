"""Mitigation action history (docs/PROJECT_PLAN.md 7.1, 7.4). Models only."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel

from app.schemas.incident import ProposedAction

MitigationMode = Literal["simulated", "real"]


class ActionOut(ProposedAction):
    id: str
    incident_id: str
    mode: MitigationMode
    executed_by: Literal["bouncer", "analyst"]
    success: bool
    created_at: AwareDatetime
