"""API shapes for /replay (docs/PROJECT_PLAN.md 7.5, 7.7)."""

from typing import Literal

from pydantic import BaseModel, Field

DEFAULT_SPEED = 10.0
DEFAULT_MIN_DURATION = 8.0


class ReplayScenarioRequest(BaseModel):
    scenario: str = Field(examples=["T1003.001"])
    speed: float = Field(default=DEFAULT_SPEED, gt=0, le=100_000, description="1 = real time; 10 = ten times faster")
    min_duration_seconds: float = Field(
        default=DEFAULT_MIN_DURATION,
        ge=0,
        le=600,
        description="Stretch very short attacks to at least this long so they are watchable. 0 = off.",
    )


class ScenarioInfo(BaseModel):
    scenario: str
    name: str
    events: int
    host: str
    anchor: Literal["sigma", "fallback"]
    expected_route: Literal["auto", "human", "dismiss"]


class ReplayRunOut(BaseModel):
    run_id: str
    scenario: str
    name: str
    host: str
    events: int
    speed: float  # as requested
    duration_seconds: float  # how long the replay will take
    status: Literal["running", "done", "failed", "cancelled"]
