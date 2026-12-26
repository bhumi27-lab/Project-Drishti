"""Incident shapes (docs/PROJECT_PLAN.md 7.1, 7.5). Models only: the endpoints come with the graph (Phase 6)."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field

from app.schemas.alert import Severity

ActionType = Literal["block_ip", "kill_process", "isolate_host"]
# Where the incident is in the pipeline; `human` = waiting for an analyst.
Stage = Literal["watcher", "detective", "gate", "bouncer", "human", "closed"]
Decision = Literal["auto", "human", "dismiss"]
IncidentStatus = Literal["open", "blocked", "approved", "rejected", "escalated", "dismissed"]


class ProposedAction(BaseModel):
    type: ActionType
    target: str = Field(min_length=1, description="IP, host, or host + ProcessGuid")


class ProposedActionOut(ProposedAction):
    """A proposed action as the API shows it. For kill_process: which process the ProcessGuid in ``target`` is."""

    image: str | None = None
    process_id: str | None = None  # Sysmon's ProcessId, from the alert's events


class IncidentOut(BaseModel):
    id: str
    alert_id: str
    host: str
    summary: str
    severity: Severity
    stage: Stage
    technique_id: str | None = None
    technique_name: str | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    decision: Decision | None = None
    status: IncidentStatus
    proposed_action: ProposedActionOut | None = None
    created_at: AwareDatetime
    closed_at: AwareDatetime | None = None
    reason: str | None = None  # while it waits for a person: why (gate decision, refused action, LLM down, ...)


class StageChange(BaseModel):
    """WebSocket ``stage_change``: the incident moved to another stage (``from`` is None when it is opened).

    ``closed`` is the end ("done"); an incident can also go back, e.g. detective -> watcher for more context.
    """

    model_config = {"populate_by_name": True, "serialize_by_alias": True}

    incident_id: str
    from_: Stage | None = Field(alias="from")
    to: Stage
    at: AwareDatetime
    incident: IncidentOut
