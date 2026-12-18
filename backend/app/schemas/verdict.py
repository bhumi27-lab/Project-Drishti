"""The Detective's verdict: what the LLM must return, validated strictly (``IncidentState.llm_verdict``)."""

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

SuggestedAction = Literal["block_ip", "kill_process", "isolate_host", "none"]
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class DetectiveVerdict(BaseModel):
    """Exactly these keys, these types. Unknown keys, strings for booleans, out-of-range numbers: rejected."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    technique_id: str | None
    technique_name: Annotated[str, Field(max_length=200)] | None
    is_malicious: StrictBool
    confidence: Annotated[float, Field(ge=0.0, le=1.0, strict=True)]
    reasoning: Annotated[str, Field(min_length=1, max_length=2000)]
    suggested_action: SuggestedAction
    needs_more_context: StrictBool
    context_query: dict[str, Any] | None  # checked against ContextQuery by the Detective (with the alert's defaults)
    agrees_with_hint: StrictBool

    @field_validator("technique_id")
    @classmethod
    def _technique_format(cls, v: str | None) -> str | None:
        if v is None or v.lower() in ("", "none", "null", "n/a"):
            return None
        v = v.upper()
        if not _TECHNIQUE.match(v):
            raise ValueError("technique_id must look like T1234 or T1234.567")
        return v

    @model_validator(mode="after")
    def _consistent(self) -> "DetectiveVerdict":
        if not self.is_malicious and self.suggested_action != "none":
            raise ValueError("suggested_action must be 'none' when is_malicious is false")
        if self.needs_more_context and not self.context_query:
            raise ValueError("needs_more_context is true but context_query is empty")
        if not self.needs_more_context:
            self.context_query = None  # nothing to fetch: a stray query is ignored
        if self.technique_id is None:
            self.technique_name = None
        return self


def verdict_json_schema() -> dict[str, Any]:
    """JSON schema for providers that can constrain their output to it (Ollama ``format``)."""
    return DetectiveVerdict.model_json_schema()


class VerdictOut(BaseModel):
    """``IncidentState.llm_verdict`` for the API: the verdict (absent when the LLM gave none) and how it went."""

    model_config = ConfigDict(extra="ignore")

    technique_id: str | None = None
    technique_name: str | None = None
    is_malicious: bool | None = None
    confidence: float | None = None
    reasoning: str | None = None
    suggested_action: SuggestedAction | None = None
    needs_more_context: bool | None = None
    context_query: dict[str, Any] | None = None
    agrees_with_hint: bool | None = None
    route: Literal["gate", "human", "context"]
    reason: str | None = None
    provider: str | None = None
    model: str | None = None
    attempts: int = 0
    latency_ms: float = 0
    errors: list[str] = []
