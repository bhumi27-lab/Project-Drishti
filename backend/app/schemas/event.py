"""Common event format: the one shape every log has when it reaches the Watcher.

See docs/PROJECT_PLAN.md section 7.6. Sysmon XML is parsed by ``app.ingest`` and
mapped onto this model; other log sources would be mapped the same way.
"""

from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, Field

# Scenario value for normal background activity (everything else is a technique id).
SCENARIO_BACKGROUND = "background"


class NormalizedEvent(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    # Replay time once the replayer re-stamps it; the original Sysmon time is kept
    # in ``parsed["OriginalTime"]``.
    timestamp: AwareDatetime
    host: str = Field(min_length=1)  # <Computer>
    event_id: int = Field(ge=0)  # Sysmon EventID: 1 process, 3 network, 8 remote thread, 10 process access, ...
    process: str | None = None  # Image (SourceImage for EventID 8 and 10)
    parent_process: str | None = None  # ParentImage
    command_line: str | None = None
    user: str | None = None
    src_ip: str | None = None  # EventID 3 only
    dst_ip: str | None = None  # EventID 3 only
    raw: str  # original <Event> XML, untouched
    # Every System + EventData field under its original Sysmon name. The Sigma
    # rules match on this dict, so do not rename keys.
    parsed: dict[str, str]
    scenario: str | None = None  # "T1003.001" ... / "background" / None for live ingest
