"""POST /demo/reset (docs/PROJECT_PLAN.md 7.5): empty the pipeline's data before a demo."""

from typing import Literal

from pydantic import BaseModel


class ResetRequest(BaseModel):
    confirm: Literal[True]  # must be said out loud: the data does not come back


class ResetOut(BaseModel):
    """How many rows were deleted."""

    logs: int
    alerts: int
    investigations: int
    actions: int
    approvals: int
    containment: int  # blocked IPs, isolated hosts and killed processes
