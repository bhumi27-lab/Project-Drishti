"""The replayer honours the Bouncer: events a simulated block would have stopped are dropped, counted, never stored."""

import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from app.db.investigation_models import BlockedIp, IsolatedHost, KilledProcess
from app.db.live_models import Log
from app.db.session import SessionLocal
from app.ingest.normalize import normalize_file
from app.services.containment_service import ContainmentFilter, containment_changed, release_all
from app.services.context_service import acting_guid
from app.services.event_pipeline import REPLAY_DIR
from app.services.log_service import save_event
from tests.test_replay import run_and_wait

LSASS_HOST = "win-dc-807.attackrange.local"
C2 = "34.218.235.219"  # what the T1055 injector connects to


def contain(*rows) -> None:
    with SessionLocal() as db:
        db.add_all(rows)
        db.commit()


def stored(**where) -> int:
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(Log).filter_by(**where)) or 0


def slice_events(scenario: str):
    return list(normalize_file(REPLAY_DIR / f"attacks/{scenario}.xml", scenario=scenario))


def test_nothing_is_dropped_without_blocks(client, replay_service) -> None:
    run = run_and_wait(client, replay_service, "T1003.001")
    r = replay_service.runs[run["run_id"]]
    assert r.played == run["events"] and r.dropped == 0


def test_an_isolated_host_goes_silent(client, replay_service) -> None:
    contain(IsolatedHost(host=LSASS_HOST, reason="test"))
    run = run_and_wait(client, replay_service, "T1003.001")
    r = replay_service.runs[run["run_id"]]
    assert (r.played, r.dropped) == (0, run["events"]) and stored() == 0
    assert r.to_out().dropped == run["events"]


def test_a_released_host_and_an_expired_block_let_events_through(client, replay_service) -> None:
    past = datetime.now(UTC) - timedelta(minutes=1)
    contain(IsolatedHost(host=LSASS_HOST.upper(), reason="t", released_at=past), BlockedIp(ip=C2, reason="t", expires_at=past))
    assert replay_service.runs[run_and_wait(client, replay_service, "T1003.001")["run_id"]].dropped == 0
    assert replay_service.runs[run_and_wait(client, replay_service, "T1055")["run_id"]].dropped == 0


def test_a_blocked_ip_drops_only_the_connections_to_it(client, replay_service) -> None:
    contain(BlockedIp(ip=C2, reason="test"))
    run = run_and_wait(client, replay_service, "T1055")
    r = replay_service.runs[run["run_id"]]
    to_c2 = sum(1 for e in slice_events("T1055") if C2 in (e.src_ip, e.dst_ip))
    assert to_c2 == 8 and r.dropped == to_c2 and r.played == run["events"] - to_c2
    assert stored(dst_ip=C2) == 0 and stored(event_id=3) > 0  # other connections still arrive


def test_a_killed_process_and_all_its_descendants_go_silent(client, replay_service) -> None:
    events = slice_events("T1059")
    parent_of = {e.parsed["ProcessGuid"].upper(): (e.parsed.get("ParentProcessGuid") or "").upper() for e in events if e.event_id == 1}
    root = Counter(parent_of.values()).most_common(1)[0][0]  # the PowerShell that started the others (its own start is not in the slice)
    family = {root}
    while grown := {g for g, p in parent_of.items() if p in family} - family:
        family |= grown
    victims = [e for e in events if (acting_guid(e.parsed) or "").upper() in family]
    assert len(family) > 1 and victims

    contain(KilledProcess(host=events[0].host.lower(), process_guid=root, reason="test"))
    run = run_and_wait(client, replay_service, "T1059")
    r = replay_service.runs[run["run_id"]]
    assert r.dropped == len(victims) and r.played == run["events"] - len(victims)


def test_children_started_before_the_kill_are_found_through_stored_logs(clean_db) -> None:
    events = slice_events("T1059")
    with SessionLocal() as db:  # the process tree is already in the database (it ran before the kill)
        for e in events:
            save_event(db, e)
    child = next(e for e in events if e.event_id == 1 and e.parsed.get("ParentProcessGuid"))
    parent = child.parsed["ParentProcessGuid"].upper()
    later = child.model_copy(update={"event_id": 5, "id": uuid.uuid4()})  # the child doing something later (not a creation)
    contain(KilledProcess(host=child.host.lower(), process_guid=parent, reason="test"))
    assert "ancestor" in ContainmentFilter(SessionLocal).reason_to_drop(later)


def test_a_process_whose_creation_was_dropped_stays_dropped(clean_db) -> None:
    host, killed, child, grandchild = "ws1", "{AAAAAAAA-0000-0000-0000-000000000001}", "{AAAAAAAA-0000-0000-0000-000000000002}", "{AAAAAAAA-0000-0000-0000-000000000003}"
    base = slice_events("T1059")[0]

    def event(eid: int, guid: str, parent: str | None = None):
        parsed = {**base.parsed, "ProcessGuid": guid, **({"ParentProcessGuid": parent} if parent else {})}
        return base.model_copy(update={"host": host, "event_id": eid, "parsed": parsed, "id": uuid.uuid4()})

    contain(KilledProcess(host=host, process_guid=killed, reason="test"))
    f = ContainmentFilter(SessionLocal)
    assert f.reason_to_drop(event(1, child, killed)) is not None  # never stored, so only the filter remembers it
    assert f.reason_to_drop(event(1, grandchild, child)) is not None
    assert f.reason_to_drop(event(3, grandchild)) is not None
    assert f.reason_to_drop(event(1, "{AAAAAAAA-0000-0000-0000-000000000009}", "{BBBBBBBB-0000-0000-0000-000000000000}")) is None
    other_host = event(1, child, killed).model_copy(update={"host": "ws2"})
    assert ContainmentFilter(SessionLocal).reason_to_drop(other_host) is None  # a kill is per host


def test_blocks_are_cached_but_a_bouncer_action_is_seen_at_once(clean_db) -> None:
    from app.services.containment_service import REFRESH_SECONDS, containment_changed

    now = [0.0]
    f = ContainmentFilter(SessionLocal, clock=lambda: now[0])
    e = slice_events("T1003.001")[0]
    assert f.reason_to_drop(e) is None and f.nothing_blocked()  # one query, then none while nothing is blocked
    contain(IsolatedHost(host=LSASS_HOST, reason="written by another process"))
    assert f.nothing_blocked()  # not seen yet ...
    now[0] = REFRESH_SECONDS + 0.1
    assert f.reason_to_drop(e) is not None  # ... but within the refresh time
    with SessionLocal() as db:
        release_all(db, by="test")
        db.commit()
    containment_changed()
    assert not f.nothing_blocked() and f.reason_to_drop(e) is None  # a change in this process: at once


def test_ip_matching_ignores_spelling(clean_db) -> None:
    contain(BlockedIp(ip="2001:db8::7", reason="t"))
    e = slice_events("T1055")[0].model_copy(update={"src_ip": "2001:0db8:0000:0000:0000:0000:0000:0007"})
    assert ContainmentFilter(SessionLocal).reason_to_drop(e) == "2001:db8::7 is blocked"


def test_live_ingest_is_never_filtered(client) -> None:
    contain(IsolatedHost(host=LSASS_HOST, reason="test"))
    e = slice_events("T1003.001")[0]
    res = client.post("/api/v1/logs/ingest", json={"events": [e.model_dump(mode="json")]})
    assert res.status_code < 300, res.text
    assert stored(host=LSASS_HOST) == 1


def test_release_all_lifts_every_block_but_keeps_the_history(client, replay_service) -> None:
    contain(IsolatedHost(host=LSASS_HOST, reason="t"), BlockedIp(ip=C2, reason="t"),
            KilledProcess(host="ws1", process_guid="{AAAAAAAA-0000-0000-0000-000000000001}", reason="t"))
    with SessionLocal() as db:
        assert release_all(db, by="test") == {"ips": 1, "hosts": 1, "processes": 1}
        db.commit()
        assert db.scalar(select(func.count()).select_from(IsolatedHost)) == 1  # released, not deleted
    containment_changed()
    run = run_and_wait(client, replay_service, "T1003.001")
    assert replay_service.runs[run["run_id"]].dropped == 0
