"""GET /incidents/{id}: an incident with everything the agents saw and did (docs/PROJECT_PLAN.md 7.5)."""

from typing import Annotated, Literal

from pydantic import BaseModel, Field

from app.schemas.action import ActionOut
from app.schemas.alert import AlertOut
from app.schemas.approval import ApprovalOut
from app.schemas.audit import AuditOut
from app.schemas.context import ContextEvent, ContextRequestOut, ProcessChain
from app.schemas.gate import GateBreakdown
from app.schemas.incident import IncidentOut
from app.schemas.verdict import VerdictOut


class MitreMatchOut(BaseModel):
    """rag.retriever.MitreMatch, without importing the retriever (and ChromaDB) into the API."""

    technique_id: str
    name: str
    full_name: str
    tactics: list[str]
    tactic_names: list[str]
    platforms: list[str]
    url: str | None
    similarity: float
    source: Literal["hint", "semantic", "both"]
    excerpt: str


RelatedEvent = Annotated[ContextEvent | ProcessChain, Field(discriminator="kind")]


class IncidentDetailOut(IncidentOut):
    alert: AlertOut
    verdict: VerdictOut | None
    mitre_matches: list[MitreMatchOut]
    confidence_breakdown: GateBreakdown | None
    context_requests: list[ContextRequestOut]
    related_events: list[RelatedEvent]  # parent chains and fetched events
    actions: list[ActionOut]
    approvals: list[ApprovalOut]
    audit: list[AuditOut]
