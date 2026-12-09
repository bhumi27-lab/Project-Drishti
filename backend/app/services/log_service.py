"""Store and search events (the ``logs`` table)."""

from uuid import UUID

from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.orm import Session

from app.db.live_models import Log
from app.schemas.event import NormalizedEvent

# Free-text search looks in these columns and in a few Sysmon fields kept in ``parsed``.
_SEARCH_COLUMNS = (Log.host, Log.process, Log.parent_process, Log.command_line, Log.user, Log.src_ip, Log.dst_ip)
_SEARCH_PARSED_KEYS = ("TargetImage", "TargetFilename", "TargetObject", "QueryName", "ImageLoaded", "PipeName")


def save_event(db: Session, event: NormalizedEvent) -> Log:
    """Insert one event and commit. The caller owns the session."""
    rec = Log(
        id=event.id,
        timestamp=event.timestamp,
        host=event.host,
        event_id=event.event_id,
        process=event.process,
        parent_process=event.parent_process,
        command_line=event.command_line,
        user=event.user,
        src_ip=event.src_ip,
        dst_ip=event.dst_ip,
        raw=event.raw,
        parsed=event.parsed,
        scenario=event.scenario,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _filters(
    q: str | None,
    host: str | None,
    event_id: int | None,
    scenario: str | None,
    alert_id: UUID | None,
) -> list:
    conds: list = []
    if host:
        conds.append(Log.host == host)
    if event_id is not None:
        conds.append(Log.event_id == event_id)
    if scenario:
        conds.append(Log.scenario == scenario)
    if alert_id:
        conds.append(Log.alert_id == alert_id)
    if q:
        needle = q.lower()
        targets = [func.lower(c) for c in _SEARCH_COLUMNS]
        targets += [func.lower(cast(Log.parsed[k].astext, Text)) for k in _SEARCH_PARSED_KEYS]
        conds.append(or_(*(t.contains(needle, autoescape=True) for t in targets)))
    return conds


def list_logs(
    db: Session,
    *,
    q: str | None = None,
    host: str | None = None,
    event_id: int | None = None,
    scenario: str | None = None,
    alert_id: UUID | None = None,
    limit: int = 300,
) -> tuple[list[Log], int]:
    """Newest first. Returns (rows, total number of rows matching the filters)."""
    conds = _filters(q, host, event_id, scenario, alert_id)
    total = db.scalar(select(func.count()).select_from(Log).where(*conds)) or 0
    rows = db.scalars(select(Log).where(*conds).order_by(Log.timestamp.desc(), Log.id).limit(limit)).all()
    return list(rows), total
