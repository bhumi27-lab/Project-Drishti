"""Body and result of POST /logs/ingest (docs/PROJECT_PLAN.md 7.5)."""

from typing import Self
from uuid import UUID

from pydantic import BaseModel, Field, model_validator

from app.schemas.event import NormalizedEvent

MAX_EVENTS = 500  # per request
MAX_XML_CHARS = 2_000_000


class IngestRequest(BaseModel):
    """Send exactly one of: already-normalised events, or raw Sysmon XML (one or many ``<Event>``)."""

    events: list[NormalizedEvent] | None = Field(default=None, max_length=MAX_EVENTS, description="NormalizedEvent JSON, kept as sent (own timestamp and id)")
    sysmon_xml: str | None = Field(default=None, max_length=MAX_XML_CHARS, description="Raw Sysmon <Event> XML, normalised on arrival")
    scenario: str | None = Field(default=None, max_length=64, description="Optional label for sysmon_xml events; the Watcher never reads it")

    @model_validator(mode="after")
    def _exactly_one_source(self) -> Self:
        if (self.events is None) == (self.sysmon_xml is None):
            raise ValueError("send exactly one of 'events' or 'sysmon_xml'")
        if self.events is not None and not self.events:
            raise ValueError("'events' is empty")
        if self.sysmon_xml is not None and not self.sysmon_xml.strip():
            raise ValueError("'sysmon_xml' is empty")
        return self


class IngestResult(BaseModel):
    stored: int
    event_ids: list[UUID]  # in the order they were processed
