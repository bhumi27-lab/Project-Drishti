"""Historical context for an alert: past events by host / user / process, plus parent chains.

Used by the Watcher's ``fetch_context`` node (the Detective asks, the Watcher answers).
Parent chains follow Sysmon ProcessGuid -> ParentProcessGuid through the stored
EventID 1 records, which works across time windows and survives PID reuse.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.live_models import Log
from app.schemas.context import ChainLink, ContextEvent, ContextQuery, ContextResult, ProcessChain

MAX_CHAIN_DEPTH = 8
MAX_CHAINS = 3  # without a process_guid: chains for the newest distinct processes among the matches

# Where Sysmon keeps the acting / target process GUID (the spelling differs per EventID).
ACTING_GUID_KEYS = ("ProcessGuid", "SourceProcessGuid", "SourceProcessGUID")
TARGET_GUID_KEYS = ("TargetProcessGuid", "TargetProcessGUID")
_TARGET_KEYS = ("TargetImage", "TargetFilename", "TargetObject", "QueryName")


def acting_guid(parsed: dict) -> str | None:
    return next((parsed[k] for k in ACTING_GUID_KEYS if parsed.get(k)), None)


def _like_suffix(value: str) -> str:
    """LIKE pattern for '...\\<value>' with '!' as the escape character."""
    escaped = value.lower().replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return "%\\" + escaped


def _filters(q: ContextQuery) -> list:
    conds: list = []
    if q.host:
        conds.append(func.lower(Log.host) == q.host.lower())
    if q.user:
        name = q.user.lower()
        conds.append(or_(func.lower(Log.user) == name, func.lower(Log.user).like(_like_suffix(name), escape="!")))
    if q.process:
        image = q.process.lower()
        if "\\" in image:  # a full path: exact (case-insensitive)
            conds.append(func.lower(Log.process) == image)
        else:  # a file name: any path ending in it
            conds.append(or_(func.lower(Log.process) == image, func.lower(Log.process).like(_like_suffix(image), escape="!")))
    if q.process_guid:
        conds.append(or_(*(Log.parsed.contains({k: q.process_guid}) for k in ACTING_GUID_KEYS + TARGET_GUID_KEYS)))
    around = q.around or datetime.now(UTC)
    conds.append(Log.timestamp >= around - timedelta(seconds=q.before_seconds))
    conds.append(Log.timestamp <= around + timedelta(seconds=q.after_seconds))
    return conds


def to_context_event(rec: Log) -> ContextEvent:
    parsed = rec.parsed or {}
    return ContextEvent(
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
        process_guid=acting_guid(parsed),
        target=next((parsed[k] for k in _TARGET_KEYS if parsed.get(k)), None),
        alert_id=rec.alert_id,
    )


def _creation(db: Session, guid: str) -> Log | None:
    """The process's own EventID 1 record, at any age (served by the GIN index on parsed)."""
    return db.scalars(
        select(Log).where(Log.event_id == 1, Log.parsed.contains({"ProcessGuid": guid})).order_by(Log.timestamp).limit(1)
    ).first()


def _link_from_creation(rec: Log) -> ChainLink:
    p = rec.parsed
    return ChainLink(process_guid=p.get("ProcessGuid"), process_id=p.get("ProcessId"), image=rec.process,
                     command_line=rec.command_line, user=rec.user, timestamp=rec.timestamp, log_id=rec.id,
                     source="process_create")


def _link_from_parent_fields(child: Log) -> ChainLink:
    p = child.parsed
    return ChainLink(process_guid=p.get("ParentProcessGuid"), process_id=p.get("ParentProcessId"),
                     image=p.get("ParentImage") or child.parent_process, command_line=p.get("ParentCommandLine"),
                     user=p.get("ParentUser"), timestamp=None, log_id=None, source="parent_fields")


def _link_from_event(rec: Log, guid: str) -> ChainLink:
    p = rec.parsed
    pid = p.get("SourceProcessId") if guid in (p.get("SourceProcessGuid"), p.get("SourceProcessGUID")) else p.get("ProcessId")
    return ChainLink(process_guid=guid, process_id=pid, image=rec.process, command_line=rec.command_line,
                     user=rec.user, timestamp=rec.timestamp, log_id=rec.id, source="event")


def parent_chain(db: Session, guid: str, seen_in: Log | None = None) -> ProcessChain:
    """The process and its ancestors, newest first, until an ancestor's creation was never logged.

    ``seen_in`` is an event of the process, used for links[0] if its own creation is not stored.
    """
    links: list[ChainLink] = []
    visited: set[str] = set()
    current: str | None = guid
    child: Log | None = None
    while current and current not in visited:
        if len(links) == MAX_CHAIN_DEPTH:
            return ProcessChain(process_guid=guid, links=links, truncated=True)
        visited.add(current)
        created = _creation(db, current)
        if created is None:
            if child is not None:  # known only from its child's Parent* fields
                links.append(_link_from_parent_fields(child))
            elif seen_in is not None:
                links.append(_link_from_event(seen_in, current))
            break
        links.append(_link_from_creation(created))
        child = created
        current = created.parsed.get("ParentProcessGuid")
    return ProcessChain(process_guid=guid, links=links, truncated=False)


def _summary(q: ContextQuery, total: int, shown: int, chains: list[ProcessChain]) -> str:
    scope = q.host or "all hosts"
    text = f"{total} event(s) on {scope}" + (f", newest {shown} returned" if shown < total else "")
    if chains and chains[0].links:
        names = [(link.image or "?").rsplit("\\", 1)[-1] for link in chains[0].links]
        text += "; chain: " + " <- ".join(names)
    return text


def fetch_context(db: Session, q: ContextQuery) -> ContextResult:
    """Events matching every given filter inside the time window (newest first), and parent chains."""
    conds = _filters(q)
    total = db.scalar(select(func.count()).select_from(Log).where(*conds)) or 0
    rows = list(db.scalars(select(Log).where(*conds).order_by(Log.timestamp.desc(), Log.id).limit(q.limit)).all())

    roots: list[tuple[str, Log | None]] = []
    if q.process_guid:
        roots.append((q.process_guid, next((r for r in rows if acting_guid(r.parsed) == q.process_guid), None)))
    else:
        for r in rows:
            g = acting_guid(r.parsed)
            if g and g not in {root for root, _ in roots}:
                roots.append((g, r))
            if len(roots) == MAX_CHAINS:
                break
    chains = [parent_chain(db, g, seen) for g, seen in roots]
    chains = [c for c in chains if c.links]
    return ContextResult(
        query=q,
        total=total,
        events=[to_context_event(r) for r in rows],
        chains=chains,
        summary=_summary(q, total, len(rows), chains),
    )
