"""Alert correlation: hits on one host for one ATT&CK technique within a time window become one alert."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update

from app.agents.watcher import (
    CORRELATION_WINDOW_SECONDS,
    MAX_ALERT_SPAN_SECONDS,
    Detection,
    WatcherLite,
    correlation_key,
)
from app.db.live_models import Alert
from app.ingest.normalize import normalize_file
from app.schemas.event import NormalizedEvent
from app.services.event_pipeline import REPLAY_DIR
from app.services.log_service import save_event

HOST = "win-test-01.lab.local"


def det(technique: str | None, rule_file: str | None = "x.yml") -> Detection:
    return Detection(key=rule_file or f"fallback:{technique}", rule_title="t", rule_file=rule_file, technique_id=technique,
                     technique_name=None, severity="low", detection="sigma" if rule_file else "fallback")


@pytest.mark.parametrize(
    ("technique", "rule_file", "key"),
    [
        ("T1003.001", "t1003_lsass_memdump.yml", "T1003"),
        ("T1003", "other.yml", "T1003"),  # parent and sub-technique share a key
        ("T1059", None, "T1059"),  # a stand-in hit meets a T1059.001 Sigma hit
        ("t1059.001", "y.yml", "T1059"),
        (None, "untagged.yml", "rule:untagged.yml"),
    ],
)
def test_correlation_key(technique: str | None, rule_file: str | None, key: str) -> None:
    assert correlation_key(det(technique, rule_file)) == key


def test_window_defaults() -> None:
    assert (CORRELATION_WINDOW_SECONDS, MAX_ALERT_SPAN_SECONDS) == (60.0, 600.0)


# --- through PostgreSQL ------------------------------------------------------------------------


def first_event(slice_file: str, process: str) -> NormalizedEvent:
    return next(e for e in normalize_file(REPLAY_DIR / slice_file) if process in (e.process or "").lower())


WHOAMI = first_event("attacks/T1033.xml", "whoami.exe")  # Sigma t1033_whoami -> key T1033
SCHTASKS = first_event("attacks/T1053.005.xml", "schtasks.exe")  # Sigma t1053_schtasks -> key T1053


def feed(watcher: WatcherLite, hits: list[tuple[NormalizedEvent, float]], t0: datetime) -> None:
    """Save each event (as if ingested) at t0 + seconds on one host, then let the Watcher see it."""
    from app.db.session import SessionLocal

    async def run() -> None:
        for event, seconds in hits:
            ev = event.model_copy(update={"id": uuid.uuid4(), "host": HOST, "timestamp": t0 + timedelta(seconds=seconds)})
            with SessionLocal() as db:
                save_event(db, ev)
            await watcher.handle(ev)

    asyncio.run(run())


def alerts(client) -> list[dict]:
    return sorted(client.get("/api/v1/alerts", params={"host": HOST}).json(), key=lambda a: a["first_seen"])


T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def test_same_technique_merges_and_other_techniques_split(client, watcher) -> None:
    feed(watcher, [(WHOAMI, 0), (SCHTASKS, 5), (WHOAMI, 20), (SCHTASKS, 30)], T0)
    got = {a["correlation_key"]: a for a in alerts(client)}
    assert set(got) == {"T1033", "T1053"}
    assert got["T1033"]["hit_count"] == 2 and got["T1053"]["hit_count"] == 2
    assert got["T1053"]["technique_id"] == "T1053.005" and got["T1053"]["mitre_hints"][0] == "T1053.005"


def test_another_host_gets_its_own_alert(client, watcher) -> None:
    from app.db.session import SessionLocal

    feed(watcher, [(WHOAMI, 0), (WHOAMI, 1)], T0)
    other = WHOAMI.model_copy(update={"id": uuid.uuid4(), "host": "win-other.lab.local", "timestamp": T0})
    with SessionLocal() as db:
        save_event(db, other)
    asyncio.run(watcher.handle(other))
    assert [a["hit_count"] for a in alerts(client)] == [2]
    assert [a["hit_count"] for a in client.get("/api/v1/alerts", params={"host": "win-other"}).json()] == [1]


def test_events_out_of_order_stay_in_one_alert(client, watcher) -> None:
    feed(watcher, [(WHOAMI, 40), (WHOAMI, 0), (WHOAMI, 90)], T0)  # 0 is within 60 s before 40; 90 within 60 s after 40
    (a,) = alerts(client)
    assert a["hit_count"] == 3
    assert datetime.fromisoformat(a["first_seen"]) == T0
    assert datetime.fromisoformat(a["last_seen"]) == T0 + timedelta(seconds=90)


def test_a_quiet_gap_opens_a_new_alert(client, watcher) -> None:
    feed(watcher, [(WHOAMI, 0), (WHOAMI, 60), (WHOAMI, 121)], T0)  # 60 s gap joins, 61 s does not
    assert [a["hit_count"] for a in alerts(client)] == [2, 1]


def test_an_alert_spans_at_most_ten_minutes(client, watcher) -> None:
    feed(watcher, [(WHOAMI, s) for s in range(0, 651, 50)], T0)  # a steady drip every 50 s, 0..650
    first, second = alerts(client)
    assert first["hit_count"] == 13 and second["hit_count"] == 1  # 0..600 in one, 650 starts the next
    span = datetime.fromisoformat(first["last_seen"]) - datetime.fromisoformat(first["first_seen"])
    assert span == timedelta(seconds=MAX_ALERT_SPAN_SECONDS)


def test_a_closed_alert_is_never_reopened(client, watcher) -> None:
    from app.db.session import SessionLocal

    feed(watcher, [(WHOAMI, 0)], T0)
    with SessionLocal() as db:
        db.execute(update(Alert).values(status="closed"))
        db.commit()
    feed(watcher, [(WHOAMI, 10)], T0)
    assert [(a["status"], a["hit_count"]) for a in alerts(client)] == [("closed", 1), ("new", 1)]


def test_correlation_survives_a_restart(client, watcher, hub, sigma_rules) -> None:
    from app.db.session import SessionLocal

    feed(watcher, [(WHOAMI, 0)], T0)
    fresh = WatcherLite(SessionLocal, hub, sigma_rules)  # nothing in memory: the open alert comes from PostgreSQL
    feed(fresh, [(WHOAMI, 30)], T0)
    (a,) = alerts(client)
    assert a["hit_count"] == 2 and len(a["event_ids"]) == 2


def test_a_stronger_rule_renames_the_alert_and_rule_hits_count_per_rule(client, watcher) -> None:
    events = [e for e in normalize_file(REPLAY_DIR / "attacks/T1003.001.xml") if watcher.detect(e)]
    feed(watcher, [(e, i * 0.5) for i, e in enumerate(events)], T0)
    (a,) = alerts(client)
    assert a["severity"] == "high" and a["rule_title"] == "Lsass Memory Dump via Comsvcs DLL"  # opened as medium memdump
    assert {h["rule_file"]: h["hits"] for h in a["rule_hits"]} == {"t1003_lsass_memdump.yml": 6, "t1003_lsass_comsvcs.yml": 2}
    assert a["hit_count"] == 7 and a["detection"] == "sigma"
