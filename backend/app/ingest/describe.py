"""One-line, human-readable summary of an event (what the Logs page shows per line).

Works on a ``NormalizedEvent`` or a stored ``Log`` row (same attribute names).
The full record, including the original XML, stays in the database.
"""

from collections.abc import Mapping
from typing import Protocol

# Sysmon EventID -> name (Sysmon schema).
EVENT_NAMES: dict[int, str] = {
    1: "Process create",
    2: "File time changed",
    3: "Network connection",
    4: "Sysmon state",
    5: "Process terminated",
    6: "Driver loaded",
    7: "Image loaded",
    8: "Remote thread",
    9: "Raw disk access",
    10: "Process access",
    11: "File created",
    12: "Registry object",
    13: "Registry value set",
    14: "Registry rename",
    15: "File stream",
    16: "Sysmon config change",
    17: "Pipe created",
    18: "Pipe connected",
    19: "WMI filter",
    20: "WMI consumer",
    21: "WMI binding",
    22: "DNS query",
    23: "File deleted",
    24: "Clipboard change",
    25: "Process tampering",
    26: "File delete logged",
}

MAX_COMMAND_CHARS = 400


class EventLike(Protocol):
    host: str
    event_id: int
    process: str | None
    parent_process: str | None
    command_line: str | None
    src_ip: str | None
    dst_ip: str | None
    parsed: Mapping[str, str]


def _name(path: str | None) -> str:
    """File name of a Windows path ('' for none)."""
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1]


def event_name(event_id: int) -> str:
    return EVENT_NAMES.get(event_id, f"Event {event_id}")


def _detail(e: EventLike) -> str:
    p = e.parsed
    proc = _name(e.process)
    if e.event_id == 1:
        cmd = " ".join((e.command_line or "").split())
        if len(cmd) > MAX_COMMAND_CHARS:
            cmd = cmd[:MAX_COMMAND_CHARS] + "…"
        parent = _name(e.parent_process)
        return f"{proc} ← {parent}  {cmd}".strip() if parent else f"{proc}  {cmd}".strip()
    if e.event_id == 3:
        port = p.get("DestinationPort", "")
        dst = f"{e.dst_ip or '?'}:{port}" if port else (e.dst_ip or "?")
        return f"{proc} {e.src_ip or '?'} → {dst}"
    if e.event_id in (8, 10):
        extra = f"  access {p['GrantedAccess']}" if e.event_id == 10 and p.get("GrantedAccess") else ""
        return f"{proc} → {_name(p.get('TargetImage'))}{extra}"
    if e.event_id == 7:
        return f"{proc} loaded {_name(p.get('ImageLoaded'))}"
    if e.event_id in (11, 23, 26):
        return f"{proc}  {p.get('TargetFilename', '')}".strip()
    if e.event_id in (12, 13, 14):
        return f"{proc}  {p.get('TargetObject', '')}".strip()
    if e.event_id in (17, 18):
        return f"{proc}  {p.get('PipeName', '')}".strip()
    if e.event_id == 22:
        return f"{proc} queried {p.get('QueryName', '')}".strip()
    return proc


def describe_event(e: EventLike) -> str:
    """``win-dc-807  Process create: powershell.exe ← explorer.exe  "powershell.exe" -enc ...``"""
    detail = _detail(e)
    host = e.host.split(".")[0]
    return f"{host}  {event_name(e.event_id)}: {detail}" if detail else f"{host}  {event_name(e.event_id)}"
