"""fetch_context(): past events by host / user / process, parent chains by ProcessGuid, and the graph node."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from app.agents.watcher import MAX_CONTEXT_REQUESTS, fetch_context, resolve_context_query
from app.ingest.normalize import normalize_file
from app.schemas.context import ContextQuery
from app.schemas.event import NormalizedEvent
from app.services import context_service
from app.services.context_service import MAX_CHAIN_DEPTH
from app.services.event_pipeline import REPLAY_DIR
from app.services.log_service import save_event

LSASS = list(normalize_file(REPLAY_DIR / "attacks/T1003.001.xml"))
RUNDLL = next(e for e in LSASS if e.event_id == 1 and "rundll32" in (e.process or "").lower())
HOST = RUNDLL.host  # win-dc-807.attackrange.local
GUID = RUNDLL.parsed["ProcessGuid"]


# --- the query (also how the Detective's context_query is validated) --------------------------


def test_query_needs_something_to_search() -> None:
    with pytest.raises(ValidationError, match="at least one of"):
        ContextQuery()
    with pytest.raises(ValidationError, match="at least one of"):
        ContextQuery(host="h", all_hosts=True)  # all_hosts drops the host, leaving nothing
    assert ContextQuery(user="bob", host="h", all_hosts=True).host is None


def test_query_is_strict() -> None:
    with pytest.raises(ValidationError):
        ContextQuery(host="h", sql="DROP TABLE logs")  # unknown keys are rejected
    with pytest.raises(ValidationError):
        ContextQuery(host="h", limit=10_000)
    with pytest.raises(ValidationError):
        ContextQuery(host="h", before_seconds=-1)
    with pytest.raises(ValidationError):
        ContextQuery(host="h", around=datetime(2026, 1, 1))  # noqa: DTZ001 - naive times are refused
    with pytest.raises(ValidationError, match="ProcessGuid"):
        ContextQuery(process_guid="rundll32.exe")


def test_process_guid_is_normalised() -> None:
    raw = GUID.strip("{}").lower()
    assert ContextQuery(process_guid=raw).process_guid == GUID
    assert ContextQuery(process_guid=f"  {GUID} ").process_guid == GUID


def test_gaps_are_filled_from_the_alert() -> None:
    alert = {"host": HOST, "last_seen": "2020-01-01T00:00:00+00:00"}
    q = resolve_context_query({"process": "rundll32.exe"}, alert)
    assert q.host == HOST and q.around == datetime(2020, 1, 1, tzinfo=UTC)
    assert resolve_context_query({"user": "bob", "all_hosts": True}, alert).host is None
    assert resolve_context_query({"host": "other"}, alert).host == "other"
    with pytest.raises(ValueError, match="must be an object"):
        resolve_context_query("show me everything on the DC", alert)


# --- the service (PostgreSQL) ------------------------------------------------------------------


@pytest.fixture
def lsass_logs(clean_db) -> None:
    """The T1003.001 slice stored with its original times."""
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        for e in LSASS:
            save_event(db, e)


def run(q: ContextQuery):
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        return context_service.fetch_context(db, q)


def at(**kw) -> ContextQuery:
    return ContextQuery(around=RUNDLL.timestamp, **kw)


def test_parent_chain_follows_process_guids(lsass_logs) -> None:
    res = run(at(process_guid=GUID))
    (chain,) = res.chains
    assert chain.process_guid == GUID and chain.truncated is False
    names = [(link.image or "").rsplit("\\", 1)[-1].lower() for link in chain.links]
    assert names == ["rundll32.exe", "powershell.exe", "powershell.exe"]
    assert [link.source for link in chain.links] == ["process_create", "process_create", "parent_fields"]
    assert "comsvcs.dll" in chain.links[0].command_line and chain.links[0].log_id == RUNDLL.id
    assert chain.links[2].timestamp is None and chain.links[2].log_id is None  # started before the recording
    assert chain.links[1].process_guid == RUNDLL.parsed["ParentProcessGuid"]
    assert "rundll32.exe <- powershell.exe <- powershell.exe" in res.summary


def test_events_of_a_process_include_the_ones_it_was_the_target_of(lsass_logs) -> None:
    res = run(at(process_guid=GUID, before_seconds=86_400, after_seconds=3600))
    expected = {e.id for e in LSASS if GUID in {e.parsed.get(k) for k in
                ("ProcessGuid", "SourceProcessGuid", "SourceProcessGUID", "TargetProcessGuid", "TargetProcessGUID")}}
    assert {e.id for e in res.events} == expected and res.total == len(expected) > 1
    assert RUNDLL.id in expected


def test_filters_by_host_user_and_process(lsass_logs) -> None:
    by_name = run(at(host=HOST, process="RUNDLL32.EXE"))
    by_path = run(at(host=HOST, process=RUNDLL.process.upper()))
    assert by_name.total == by_path.total >= 1 and all("rundll32" in e.process.lower() for e in by_name.events)
    assert run(at(host=HOST, process="dll32.exe")).total == 0  # a file name, not a substring
    assert run(at(host=HOST, process="%")).total == 0  # LIKE wildcards are escaped

    short = run(at(host=HOST, user="administrator"))
    full = run(at(host=HOST, user="ATTACKRANGE\\Administrator"))
    assert short.total == full.total >= 1 and {e.user for e in short.events} == {RUNDLL.user}
    assert run(at(host=HOST, user="admin")).total == 0

    assert run(at(host="win-dc-000.attackrange.local", user="administrator")).total == 0
    assert run(at(all_hosts=True, user="administrator")).total == short.total


def test_time_window_limit_and_newest_first(lsass_logs) -> None:
    everything = run(at(host=HOST, before_seconds=86_400, after_seconds=3600, limit=200))
    assert everything.total == len(LSASS) == 225 and len(everything.events) == 200  # the cap
    page = run(at(host=HOST, before_seconds=86_400, after_seconds=3600, limit=5))
    assert page.total == len(LSASS) and len(page.events) == 5 and "newest 5 returned" in page.summary
    times = [e.timestamp for e in page.events]
    assert times == sorted(times, reverse=True) and times[0] == max(e.timestamp for e in LSASS)
    later = ContextQuery(host=HOST, around=RUNDLL.timestamp + timedelta(days=30))
    assert run(later).total == 0
    before_only = run(at(host=HOST, before_seconds=0, after_seconds=0))
    assert {e.id for e in before_only.events} == {e.id for e in LSASS if e.timestamp == RUNDLL.timestamp}


def test_without_a_guid_chains_come_from_the_newest_matches(lsass_logs) -> None:
    res = run(at(host=HOST, process="rundll32.exe"))
    assert res.chains and res.chains[0].links[0].image.lower().endswith("rundll32.exe")
    assert len(res.chains) <= context_service.MAX_CHAINS


def synthetic(guid: str, parent: str, n: int, event_id: int = 1, **parsed: str) -> NormalizedEvent:
    fields = {"ProcessGuid": guid, "ParentProcessGuid": parent, "Image": f"C:\\p{n}.exe", "ProcessId": str(n), **parsed}
    return NormalizedEvent(timestamp=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=n), host="lab-01",
                           event_id=event_id, process=fields["Image"], raw="<Event/>", parsed=fields)


def g(n: int) -> str:
    return "{" + f"{n:08d}-0000-0000-0000-000000000000" + "}"


def save(*events: NormalizedEvent) -> None:
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        for e in events:
            save_event(db, e)


def test_a_deep_chain_stops_at_the_depth_limit(clean_db) -> None:
    save(*(synthetic(g(i), g(i + 1), i) for i in range(MAX_CHAIN_DEPTH + 4)))  # p0 <- p1 <- ... <- p11
    (chain,) = run(ContextQuery(process_guid=g(0), around=datetime(2026, 1, 1, tzinfo=UTC))).chains
    assert len(chain.links) == MAX_CHAIN_DEPTH and chain.truncated is True
    assert [link.process_guid for link in chain.links] == [g(i) for i in range(MAX_CHAIN_DEPTH)]


def test_a_guid_loop_does_not_hang(clean_db) -> None:
    save(synthetic(g(1), g(2), 1), synthetic(g(2), g(1), 2))
    (chain,) = run(ContextQuery(process_guid=g(1), around=datetime(2026, 1, 1, tzinfo=UTC))).chains
    assert [link.process_guid for link in chain.links] == [g(1), g(2)] and chain.truncated is False


def test_a_process_seen_only_in_a_later_event(clean_db) -> None:
    access = synthetic("ignored", "ignored", 5, event_id=10, SourceProcessGUID=g(7), SourceProcessId="77")
    access.parsed.pop("ProcessGuid")
    save(access)
    res = run(ContextQuery(process_guid=g(7), around=access.timestamp))
    (chain,) = res.chains
    (link,) = chain.links
    assert (link.source, link.process_guid, link.process_id, link.log_id) == ("event", g(7), "77", access.id)
    assert res.events[0].process_guid == g(7)


# --- the graph node ----------------------------------------------------------------------------


def state(query: object, **extra) -> dict:
    alert = {"host": HOST, "last_seen": RUNDLL.timestamp.isoformat()}
    return {"incident_id": str(uuid.uuid4()), "alert": alert, "llm_verdict": {"needs_more_context": True, "context_query": query},
            "related_events": [], "context_requests": 0, "audit": [], **extra}


def test_node_adds_events_and_chain_once_and_audits(lsass_logs) -> None:
    s1 = fetch_context(state({"process": "rundll32.exe"}))
    kinds = [i["kind"] for i in s1["related_events"]]
    assert kinds.count("process_chain") >= 1 and kinds.count("event") >= 1
    assert s1["context_requests"] == 1
    (entry,) = s1["audit"]
    assert entry["actor"] == "watcher" and entry["event"] == "context_fetched"
    assert entry["details"]["query"]["host"] == HOST and entry["details"]["total"] >= 1 and entry["details"]["chains"][0] == 3

    s2 = fetch_context(s1)  # the same question again adds nothing new
    assert len(s2["related_events"]) == len(s1["related_events"]) and s2["context_requests"] == 2
    assert [a["event"] for a in s2["audit"]] == ["context_fetched", "context_fetched"]


def test_node_refuses_past_the_limit(clean_db) -> None:
    s = fetch_context(state({"process": "rundll32.exe"}, context_requests=MAX_CONTEXT_REQUESTS))
    assert s["context_requests"] == MAX_CONTEXT_REQUESTS and s["related_events"] == []
    assert s["audit"][-1]["event"] == "context_refused"


@pytest.mark.parametrize("bad", ["everything about the DC", None, {"process_guid": "nope"}, {"limit": 5, "drop": True}])
def test_node_rejects_a_bad_query_and_still_counts_it(bad: object) -> None:
    s = fetch_context(state(bad))  # never reaches the database
    assert s["context_requests"] == 1 and s["related_events"] == []
    assert s["audit"][-1]["event"] == "context_invalid" and s["audit"][-1]["details"]["error"]
