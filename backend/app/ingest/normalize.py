"""Map a parsed Sysmon event onto the common ``NormalizedEvent`` (plan section 7.6)."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from app.ingest.sysmon_xml import (
    SysmonParseError,
    iter_events_from_file,
    iter_events_from_text,
    parse_event,
)
from app.schemas.event import NormalizedEvent


def _parse_system_time(value: str) -> datetime:
    """Parse Sysmon's SystemTime ('2021-09-16T17:53:19.663906700Z', 7-9 fraction digits) to UTC."""
    text = value.strip().removesuffix("Z")
    if "." in text:
        head, frac = text.split(".", 1)
        text = f"{head}.{frac[:6]}"  # datetime keeps microseconds only
    try:
        return datetime.fromisoformat(text).replace(tzinfo=UTC)
    except ValueError as exc:
        raise SysmonParseError(f"unreadable Sysmon SystemTime: {value!r}") from exc


def _opt(parsed: dict[str, str], key: str) -> str | None:
    value = parsed.get(key, "")
    return value if value else None


def normalize_event(
    raw_xml: str,
    *,
    scenario: str | None = None,
    timestamp: datetime | None = None,
) -> NormalizedEvent:
    """Convert one raw ``<Event>`` string.

    ``timestamp`` defaults to the original Sysmon time; the replayer passes the
    replay time instead. The original time is always kept in ``parsed["OriginalTime"]``.
    """
    parsed = parse_event(raw_xml)
    original = _parse_system_time(parsed["Timestamp"])
    parsed["OriginalTime"] = parsed["Timestamp"]
    event_id = parsed["EventID"]
    try:
        event_id_num = int(event_id)
    except ValueError as exc:
        raise SysmonParseError(f"EventID is not a number: {event_id!r}") from exc

    # EventID 8 (remote thread) and 10 (process access) name the acting process SourceImage.
    process = _opt(parsed, "SourceImage") if event_id_num in (8, 10) else _opt(parsed, "Image")
    is_network = event_id_num == 3

    return NormalizedEvent(
        timestamp=timestamp or original,
        host=parsed["Computer"],
        event_id=event_id_num,
        process=process,
        parent_process=_opt(parsed, "ParentImage"),
        command_line=_opt(parsed, "CommandLine"),
        user=_opt(parsed, "User"),
        src_ip=_opt(parsed, "SourceIp") if is_network else None,
        dst_ip=_opt(parsed, "DestinationIp") if is_network else None,
        raw=raw_xml,
        parsed=parsed,
        scenario=scenario,
    )


def normalize_text(text: str, *, scenario: str | None = None) -> Iterator[NormalizedEvent]:
    """Convert every event in a block of Sysmon XML (one or many ``<Event>``)."""
    for raw in iter_events_from_text(text):
        yield normalize_event(raw, scenario=scenario)


def normalize_file(path: str | Path, *, scenario: str | None = None) -> Iterator[NormalizedEvent]:
    """Convert every event in a Sysmon XML file, streamed."""
    for raw in iter_events_from_file(path):
        yield normalize_event(raw, scenario=scenario)
