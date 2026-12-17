"""API shapes for /replay (docs/PROJECT_PLAN.md 7.5, 7.7)."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field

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
    played: int = 0  # stored and checked so far
    dropped: int = 0  # stopped by a simulated block (blocked IP, isolated host, killed process)


class ReplayStartRequest(BaseModel):
    """Body of POST /replay/start: a loop of background slices with attacks mixed in."""

    speed: float = Field(
        default=1.0,
        gt=0,
        le=100_000,
        description="1 = real time (background is ~2 events/s). Attacks always play at least 10x so they stay watchable.",
    )
    attack_every_slices: int = Field(default=3, ge=0, le=1000, description="Play one attack after this many background slices. 0 = background only.")
    scenarios: list[str] | None = Field(default=None, min_length=1, description="Which attacks to mix in, e.g. ['T1059', 'T1003.001']. Default: all.")
    max_slices: int | None = Field(default=None, ge=1, le=100_000, description="Stop by itself after this many slices. Default: run until stopped.")
    attack_min_duration_seconds: float = Field(default=DEFAULT_MIN_DURATION, ge=0, le=600, description="Stretch short attacks to at least this long. 0 = off.")


class ReplayStatusOut(BaseModel):
    """State of the replay loop (single `/replay/scenario` runs are counted, not listed)."""

    running: bool
    state: Literal["idle", "running", "stopped", "done", "failed"]  # idle = never started since the server began
    speed: float | None = None
    attack_every_slices: int | None = None
    scenarios: list[str] = []
    started_at: AwareDatetime | None = None
    slices_played: int = 0
    attacks_played: int = 0
    events_played: int = 0
    events_dropped: int = 0  # stopped by a simulated block
    current: str | None = None  # the slice playing now
    last_attack: str | None = None
    error: str | None = None
    single_runs_active: int = 0
