"""Turns the Detective's suggestion ("kill the process") into a concrete target.

The model only names the kind of action. The target always comes from the logged events,
never from the model's text, so a prompt injection cannot choose what gets blocked. If
the evidence holds no target there is no action, and a person decides.
"""

from collections import Counter
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db.live_models import Log
from app.mitigation.guard import parse_ip
from app.orchestration.state import IncidentState
from app.schemas.action import PlannedAction
from app.services.context_service import acting_guid

NETWORK_CONNECTION = 3  # Sysmon EventID
MAX_CONNECTIONS = 500


def main_process(events: list[dict[str, Any]]) -> tuple[str, str | None] | None:
    """(ProcessGuid, image) of the process behind most of the alert's events; the latest one on a tie."""
    counts: Counter[str] = Counter()
    image: dict[str, str | None] = {}
    last: dict[str, int] = {}
    for i, e in enumerate(events):  # oldest first
        guid = acting_guid(e.get("parsed") or {})
        if guid:
            guid = guid.upper()
            counts[guid] += 1
            image[guid], last[guid] = e.get("process"), i
    if not counts:
        return None
    guid = max(counts, key=lambda g: (counts[g], last[g]))
    return guid, image[guid]


def process_id_of(events: list[dict[str, Any]], guid: str) -> str | None:
    """The ProcessId Sysmon logged next to this ProcessGuid (the newest event that has it), or None."""
    wanted = guid.upper()
    for e in reversed(events):
        parsed = e.get("parsed") or {}
        if (parsed.get("ProcessGuid") or "").upper() == wanted:
            return parsed.get("ProcessId")
        if (parsed.get("SourceProcessGuid") or parsed.get("SourceProcessGUID") or "").upper() == wanted:
            return parsed.get("SourceProcessId")
    return None


def remote_ip(parsed: dict[str, Any], src: str | None, dst: str | None) -> str | None:
    """The other end of a Sysmon network connection, as seen from the host that logged it."""
    ip = parse_ip(dst if str(parsed.get("Initiated")).lower() == "true" else src)
    return None if ip is None or ip.is_loopback else str(ip)


def main_remote_ip(db: Session, host: str, events: list[dict[str, Any]]) -> str | None:
    """The address the alert's processes talked to most: from the alert's own events, else their logged connections."""
    own = Counter(ip for e in events if e.get("event_id") == NETWORK_CONNECTION
                  and (ip := remote_ip(e.get("parsed") or {}, e.get("src_ip"), e.get("dst_ip"))))
    if own:
        return own.most_common(1)[0][0]
    guids = {g for e in events if (g := acting_guid(e.get("parsed") or {}))}
    if not guids:
        return None
    rows = db.scalars(
        select(Log)
        .where(Log.event_id == NETWORK_CONNECTION, Log.host == host, or_(*(Log.parsed.contains({"ProcessGuid": g}) for g in guids)))
        .order_by(Log.timestamp.desc(), Log.id)
        .limit(MAX_CONNECTIONS)
    )
    found = Counter(ip for r in rows if (ip := remote_ip(r.parsed, r.src_ip, r.dst_ip)))
    return found.most_common(1)[0][0] if found else None


def plan_action(state: IncidentState, db: Session) -> tuple[PlannedAction | None, str]:
    """(action, why). No action when none was suggested or the evidence names no target."""
    kind = (state.get("llm_verdict") or {}).get("suggested_action")
    if kind not in ("block_ip", "kill_process", "isolate_host"):
        return None, "the Detective suggested no action"
    host = (state.get("alert") or {}).get("host")
    events = state.get("events") or []
    if not host:
        return None, f"{kind} suggested, but the alert has no host"
    if kind == "isolate_host":
        return PlannedAction(type=kind, target=host, host=host.lower()), "the host that raised the alert"
    if kind == "kill_process":
        process = main_process(events)
        if process is None:
            return None, "kill_process suggested, but the events name no process"
        guid, image = process
        return (PlannedAction(type=kind, target=f"{host} {guid}", host=host.lower(), process_guid=guid, image=image),
                "the process behind most of the alert's events")
    ip = main_remote_ip(db, host, events)
    if ip is None:
        return None, "block_ip suggested, but the alert's processes have no logged network connection"
    return PlannedAction(type=kind, target=ip, host=host.lower(), ip=ip), "the address the alert's processes talked to most"
