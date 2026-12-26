"""What the Bouncer's simulated actions do to the replay: events a real block would have stopped never arrive.

- ``block_ip``: events to or from the address (until ``expires_at``, if set)
- ``isolate_host``: every event of the host (until ``released_at``)
- ``kill_process``: events of that process (by Sysmon ProcessGuid) and of its children,
  grandchildren, ... including ones started before the kill

Only the replayer applies this. Live ingest (``POST /logs/ingest``) stores everything it is
sent: a real machine's logs show what really happened, a simulated block does not change that.
"""

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import delete, or_, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.db.investigation_models import BlockedIp, IsolatedHost, KilledProcess
from app.mitigation.guard import parse_ip
from app.schemas.event import NormalizedEvent
from app.services.context_service import acting_guid

log = logging.getLogger(__name__)

MAX_ANCESTORS = 32  # how far up a process tree to look for a killed ancestor
REFRESH_SECONDS = 2.0  # blocks written by another process are seen within this time

_generation = 0  # bumped whenever this process changes the blocks, so filters reload at once


def containment_changed() -> None:
    """Call after committing a block or a release: every filter in this process reloads before its next event."""
    global _generation
    _generation += 1


@dataclass
class Containment:
    """The blocks in force at one moment (cheap to load: these tables hold a few rows)."""

    ips: set[str] = field(default_factory=set)
    hosts: set[str] = field(default_factory=set)  # lower case
    killed: dict[str, set[str]] = field(default_factory=dict)  # host (lower) -> ProcessGuids (upper)

    @classmethod
    def load(cls, db: Session) -> "Containment":
        now = datetime.now(UTC)
        out = cls(
            ips={str(ip) for v in db.scalars(select(BlockedIp.ip).where(or_(BlockedIp.expires_at.is_(None), BlockedIp.expires_at > now)))
                 if (ip := parse_ip(v)) is not None},
            hosts={h.lower() for h in db.scalars(select(IsolatedHost.host).where(IsolatedHost.released_at.is_(None)))},
        )
        for host, guid in db.execute(select(KilledProcess.host, KilledProcess.process_guid)):
            out.killed.setdefault(host.lower(), set()).add(guid.upper())
        return out

    @property
    def empty(self) -> bool:
        return not (self.ips or self.hosts or self.killed)


class ContainmentFilter:
    """Says which replayed events to drop. Remembers the processes it dropped, so their children go too."""

    def __init__(self, session_factory: "sessionmaker[Session]", clock: Callable[[], float] = time.monotonic) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._dropped_processes: dict[str, set[str]] = {}  # host -> ProcessGuids started under a killed process
        self._snapshot: Containment | None = None
        self._loaded_at = float("-inf")
        self._generation = -1
        self._lock = threading.Lock()

    def forget(self) -> None:
        """Drop the cached blocks and the processes dropped so far."""
        with self._lock:
            self._dropped_processes.clear()
            self._snapshot, self._loaded_at = None, float("-inf")

    def _current(self) -> Containment | None:
        """The cached blocks, or None when they must be reloaded."""
        fresh = self._generation == _generation and self._clock() - self._loaded_at < REFRESH_SECONDS
        return self._snapshot if fresh else None

    def nothing_blocked(self) -> bool:
        """True when it is already known that no event can be dropped: lets the replayer skip the thread hop."""
        c = self._current()
        return c is not None and c.empty

    def reason_to_drop(self, event: NormalizedEvent) -> str | None:
        """Why this event would not exist after the simulated actions, or None to let it through (blocking: may query)."""
        with self._lock:
            c = self._current()
            if c is None:
                generation = _generation
                with self._session_factory() as db:
                    c = Containment.load(db)
                self._snapshot, self._loaded_at, self._generation = c, self._clock(), generation
        if c.empty:
            return None
        with self._session_factory() as db:
            host = event.host.lower()
            if host in c.hosts:
                return f"{event.host} is isolated"
            for value in (event.src_ip, event.dst_ip):
                ip = parse_ip(value)
                if ip is not None and str(ip) in c.ips:
                    return f"{ip} is blocked"
            killed = c.killed.get(host, set()) | self._dropped_processes.get(host, set())
            if killed and (guid := acting_guid(event.parsed)):
                ancestor = self._killed_ancestor(db, guid.upper(), event, killed)
                if ancestor is not None:
                    if event.event_id == 1:  # a new process under a killed one: it never started, nor will its children
                        self._dropped_processes.setdefault(host, set()).add(guid.upper())
                    return f"process {ancestor} was killed" if ancestor == guid.upper() else f"its ancestor {ancestor} was killed"
        return None

    def _killed_ancestor(self, db: Session, guid: str, event: NormalizedEvent, killed: set[str]) -> str | None:
        """``guid`` itself, or the nearest ancestor that was killed; None if none was. Follows ParentProcessGuid upwards."""
        from app.services.context_service import _creation  # noqa: PLC0415  the same lookup fetch_context uses

        current: str | None = guid
        parent_hint = event.parsed.get("ParentProcessGuid") if event.event_id == 1 else None
        seen: set[str] = set()
        while current and current not in seen and len(seen) < MAX_ANCESTORS:
            if current in killed:
                return current
            seen.add(current)
            if parent_hint:  # a process creation names its own parent
                current, parent_hint = parent_hint.upper(), None
                continue
            created = _creation(db, "{" + current.strip("{}") + "}") or _creation(db, current)
            current = (created.parsed.get("ParentProcessGuid") or "").upper() or None if created else None
        return None


def release_all(db: Session, by: str) -> dict[str, int]:
    """End every block: expire IPs, release hosts, forget killed processes. Returns how many of each.

    The caller commits, then calls ``containment_changed()`` (a replay in another process sees it within REFRESH_SECONDS).
    """
    now = datetime.now(UTC)
    ips = db.execute(update(BlockedIp).where(or_(BlockedIp.expires_at.is_(None), BlockedIp.expires_at > now)).values(expires_at=now)).rowcount
    hosts = db.execute(update(IsolatedHost).where(IsolatedHost.released_at.is_(None)).values(released_at=now)).rowcount
    killed = db.execute(delete(KilledProcess)).rowcount
    log.info("containment released by %s: %d IPs, %d hosts, %d processes", by, ips, hosts, killed)
    return {"ips": ips, "hosts": hosts, "processes": killed}
