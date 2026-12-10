"""Human approval of a low-confidence incident (docs/PROJECT_PLAN.md 7.1, 7.5). Models only."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field

ApprovalDecision = Literal["approve", "reject", "escalate"]


class ApprovalRequest(BaseModel):
    """Body of POST /approvals/{id}."""

    decision: ApprovalDecision
    comment: str | None = Field(default=None, max_length=2000)


class ApprovalOut(BaseModel):
    id: str
    incident_id: str
    analyst: str
    decision: ApprovalDecision
    comment: str | None = None
    created_at: AwareDatetime
