"""Dashboard numbers (docs/PROJECT_PLAN.md 7.5). Models only."""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field

PipelineStage = Literal["watcher", "detective", "gate", "bouncer", "human"]


class StageCount(BaseModel):
    processed: int = Field(ge=0, description="last 24 h")
    active: int = Field(ge=0, description="right now")


class HourlyCount(BaseModel):
    hour: AwareDatetime
    count: int = Field(ge=0)


class StatsOut(BaseModel):
    logs_processed: int = Field(ge=0)
    threats_detected: int = Field(ge=0)
    auto_blocked: int = Field(ge=0)
    awaiting_approval: int = Field(ge=0)
    pipeline: dict[PipelineStage, StageCount]
    threats_24h: list[HourlyCount] = Field(max_length=24, description="up to 24 buckets, oldest first")
