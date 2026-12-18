"""Context requests: what the Detective may ask the Watcher for, and what it gets back.

``ContextQuery`` is also how ``llm_verdict.context_query`` is validated, so it is
strict: unknown keys are rejected and every limit is capped.
"""

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_BEFORE_SECONDS = 7 * 24 * 3600
MAX_AFTER_SECONDS = 3600
MAX_EVENTS = 200
_GUID = re.compile(r"^\{?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}?$")


class ContextQuery(BaseModel):
    """Past events by host / user / process / ProcessGuid (all given filters must match)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    host: str | None = Field(default=None, min_length=1, max_length=255)
    all_hosts: bool = False  # search every host (e.g. one user moving between machines)
    user: str | None = Field(default=None, min_length=1, max_length=255)  # "DOMAIN\\name" or just "name"
    process: str | None = Field(default=None, min_length=1, max_length=500)  # "rundll32.exe" or a full path
    process_guid: str | None = None  # Sysmon ProcessGuid; its parent chain is always returned
    around: AwareDatetime | None = None  # centre of the window; the alert's last_seen if unset
    before_seconds: int = Field(default=3600, ge=0, le=MAX_BEFORE_SECONDS)
    after_seconds: int = Field(default=300, ge=0, le=MAX_AFTER_SECONDS)
    limit: int = Field(default=50, ge=1, le=MAX_EVENTS)

    @field_validator("process_guid")
    @classmethod
    def _guid(cls, v: str | None) -> str | None:
        if v is None:
            return None
        m = _GUID.match(v.strip())
        if not m:
            raise ValueError("not a Sysmon ProcessGuid")
        return "{" + m.group(1).upper() + "}"  # Sysmon writes them upper case, in braces

    @model_validator(mode="after")
    def _something_to_search(self) -> "ContextQuery":
        if self.all_hosts:
            self.host = None
        if not (self.host or self.user or self.process or self.process_guid):
            raise ValueError("give at least one of host, user, process, process_guid")
        return self


class ContextEvent(BaseModel):
    kind: Literal["event"] = "event"
    id: UUID
    timestamp: datetime
    host: str
    event_id: int
    process: str | None
    parent_process: str | None
    command_line: str | None
    user: str | None
    src_ip: str | None
    dst_ip: str | None
    process_guid: str | None  # the acting process (ProcessGuid / SourceProcessGuid)
    target: str | None  # what it touched: TargetImage, TargetFilename, TargetObject or QueryName
    alert_id: UUID | None


class ChainLink(BaseModel):
    process_guid: str | None
    process_id: str | None
    image: str | None
    command_line: str | None
    user: str | None
    timestamp: datetime | None  # None when the process was only seen as someone's parent
    log_id: UUID | None
    # process_create: its own EventID 1 is stored; parent_fields: known only from its child's
    # Parent* fields (it started before logging began); event: known only from a later event.
    source: Literal["process_create", "parent_fields", "event"]


class ProcessChain(BaseModel):
    """links[0] is the process itself, then its parent, grandparent, ..."""

    kind: Literal["process_chain"] = "process_chain"
    process_guid: str
    links: list[ChainLink]
    truncated: bool  # stopped at the depth limit, not at the oldest known ancestor


class ContextResult(BaseModel):
    query: ContextQuery
    total: int  # events matching the query (events holds the newest ``limit``)
    events: list[ContextEvent]
    chains: list[ProcessChain]
    summary: str  # one line, for the audit entry and context_requests.result_summary


class ContextRequestOut(BaseModel):
    """One Detective -> Watcher request (table ``context_requests``)."""

    id: str
    incident_id: str
    requested_by: str
    query: dict  # ContextQuery as the Detective asked it
    result_summary: str
    created_at: AwareDatetime
