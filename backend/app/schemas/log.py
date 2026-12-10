"""API shapes for /logs (docs/PROJECT_PLAN.md 7.5)."""

from uuid import UUID

from pydantic import AwareDatetime, BaseModel

from app.db.live_models import Log
from app.ingest.describe import describe_event


class LogOut(BaseModel):
    """A stored event without its raw XML (that stays in the database)."""

    id: UUID
    timestamp: AwareDatetime
    host: str
    event_id: int
    process: str | None
    parent_process: str | None
    command_line: str | None
    user: str | None
    src_ip: str | None
    dst_ip: str | None
    parsed: dict[str, str]
    scenario: str | None
    alert_id: UUID | None
    message: str  # one-line summary for the Logs page

    @classmethod
    def from_record(cls, rec: Log) -> "LogOut":
        return cls(
            id=rec.id,
            timestamp=rec.timestamp,
            host=rec.host,
            event_id=rec.event_id,
            process=rec.process,
            parent_process=rec.parent_process,
            command_line=rec.command_line,
            user=rec.user,
            src_ip=rec.src_ip,
            dst_ip=rec.dst_ip,
            parsed=rec.parsed,
            scenario=rec.scenario,
            alert_id=rec.alert_id,
            message=describe_event(rec),  # type: ignore[arg-type]  # same attributes as EventLike
        )


class LogPage(BaseModel):
    items: list[LogOut]
    total: int  # all rows matching the filters, not just this page
