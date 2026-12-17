"""Mitigation actions (docs/PROJECT_PLAN.md 7.1, 7.4): what is planned, what came of it, and the history."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel

from app.schemas.incident import ProposedAction

MitigationMode = Literal["simulated", "real"]


class PlannedAction(ProposedAction):
    """``IncidentState.action``: the proposal with its target spelled out. ``target`` is the same thing for people to read."""

    host: str | None = None  # lower case
    process_guid: str | None = None  # kill_process
    image: str | None = None
    ip: str | None = None  # block_ip


class ActionResult(BaseModel):
    """``IncidentState.action["result"]``, set by the Bouncer."""

    status: Literal["executed", "refused"]
    detail: str
    mode: MitigationMode
    executed_by: Literal["bouncer", "analyst"]


class ActionOut(ProposedAction):
    id: str
    incident_id: str
    mode: MitigationMode
    executed_by: Literal["bouncer", "analyst"]
    success: bool
    detail: str | None = None  # what was done, or why it was refused
    created_at: AwareDatetime
