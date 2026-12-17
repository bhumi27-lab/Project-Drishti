"""The Confidence Gate's weights and its breakdown (``IncidentState.confidence_breakdown``, docs/PROJECT_PLAN.md 7.4)."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

SignalName = Literal["anomaly", "mitre", "llm", "history"]
SIGNALS: tuple[SignalName, ...] = ("anomaly", "mitre", "llm", "history")
Fraction = Annotated[float, Field(ge=0.0, le=1.0)]


class GateWeights(BaseModel):
    """One weight per signal; together they must make 1, so the confidence stays in 0-1."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    anomaly: Fraction
    mitre: Fraction
    llm: Fraction
    history: Fraction

    @model_validator(mode="after")
    def _sums_to_one(self) -> Self:
        total = sum(self.model_dump().values())
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"gate weights must sum to 1, got {total:.4f}")
        return self


class SigmaLevelScores(BaseModel):
    """How anomalous a rule hit of each Sigma level counts as."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    low: Fraction = 0.40
    medium: Fraction = 0.60
    high: Fraction = 0.85
    critical: Fraction = 0.95


class Signal(BaseModel):
    value: Fraction | None  # None = not available for this incident
    weight: Fraction  # the weight actually used
    contribution: float  # weight * value
    detail: str  # where the value came from, in a few words

    @property
    def available(self) -> bool:
        return self.value is not None


class GateBreakdown(BaseModel):
    """Everything needed to replay the decision by hand."""

    signals: dict[SignalName, Signal]
    profile: str
    profile_weights: GateWeights  # as configured, before any change for this incident
    confidence: Fraction  # sum of the contributions
    threshold: Fraction
    dismiss_threshold: Fraction
    is_malicious: bool | None  # the Detective's verdict; None = there was none
    decision: Literal["auto", "human", "dismiss"]
    reason: str
