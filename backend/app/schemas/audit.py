"""Audit log rows for the API (table ``audit_log``)."""

from typing import Any

from pydantic import AwareDatetime, BaseModel


class AuditOut(BaseModel):
    id: int
    incident_id: str | None
    seq: int | None  # position in the incident's own trail; None for entries made outside a graph run
    actor: str  # watcher, detective, gate, bouncer, orchestrator, operator, or the analyst
    event: str
    input_summary: str | None
    result: str | None
    details: dict[str, Any]
    created_at: AwareDatetime
