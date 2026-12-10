"""POST /api/v1/logs/ingest: raw Sysmon XML and NormalizedEvent JSON through the same pipeline as replay."""

from itertools import islice
from uuid import uuid4

import pytest

from app.ingest.normalize import normalize_text
from app.ingest.sysmon_xml import iter_events_from_file
from app.schemas.ingest import MAX_EVENTS
from app.services.event_pipeline import REPLAY_DIR
from tests.conftest import wait_until

URL = "/api/v1/logs/ingest"


def raw_events(rel: str, n: int | None = None) -> list[str]:
    return list(islice(iter_events_from_file(REPLAY_DIR / rel), n))


def xml_of(rel: str, n: int | None = None) -> str:
    return "\n".join(raw_events(rel, n))


def background_xml(n: int = 3) -> str:
    return xml_of("background/" + sorted(p.name for p in (REPLAY_DIR / "background").glob("*.xml"))[0], n)


def stored_count(client) -> int:
    return client.get("/api/v1/logs?limit=1").json()["total"]


def alert_keys(client) -> set[str]:
    return {a["rule_file"] or f"fallback:{a['technique_id']}" for a in client.get("/api/v1/alerts").json()}


# --- valid input ----------------------------------------------------------------------


def test_xml_is_normalised_stored_and_listed(client) -> None:
    res = client.post(URL, json={"sysmon_xml": background_xml(3), "scenario": "live-test"})
    assert res.status_code == 201
    body = res.json()
    assert body["stored"] == 3 and len(body["event_ids"]) == 3
    items = client.get("/api/v1/logs").json()["items"]
    assert {i["id"] for i in items} == set(body["event_ids"])
    assert {i["scenario"] for i in items} == {"live-test"}
    assert all(i["host"] and i["message"] for i in items)


def test_ingested_events_are_broadcast_like_replayed_ones(client) -> None:
    with client.websocket_connect("/api/v1/ws/events") as ws:
        ids = client.post(URL, json={"sysmon_xml": background_xml(3)}).json()["event_ids"]
        messages = [ws.receive_json() for _ in range(3)]
    assert [m["type"] for m in messages] == ["log"] * 3
    assert [m["data"]["id"] for m in messages] == ids  # same shape and order as the replayer's messages
    assert {"timestamp", "host", "event_id", "message", "parsed"} <= set(messages[0]["data"])


def test_json_events_are_kept_as_sent(client) -> None:
    events = list(normalize_text(background_xml(2)))
    sent = [e.model_dump(mode="json") for e in events]
    res = client.post(URL, json={"events": sent})
    assert res.status_code == 201
    assert res.json()["event_ids"] == [str(e.id) for e in events]  # ids kept
    got = {i["id"]: i for i in client.get("/api/v1/logs").json()["items"]}
    for e in events:  # unlike the replayer, ingest does not re-stamp: the event happened when it says
        assert got[str(e.id)]["timestamp"].replace("Z", "+00:00") == e.timestamp.isoformat().replace("Z", "+00:00")


def test_an_attack_in_the_batch_raises_an_alert_over_xml(client) -> None:
    with client.websocket_connect("/api/v1/ws/events") as ws:
        res = client.post(URL, json={"sysmon_xml": xml_of("attacks/T1059.xml")})
        assert res.status_code == 201
        seen = set()
        while "alert" not in seen:
            seen.add(ws.receive_json()["type"])
    assert "fallback:T1059" in alert_keys(client)
    flagged = [i for i in client.get("/api/v1/logs?limit=1000").json()["items"] if i["alert_id"]]
    assert flagged  # the log lines behind the alert are marked


def test_json_events_are_detected_the_same_way(client) -> None:
    events = [e.model_dump(mode="json") for e in normalize_text(xml_of("attacks/T1021.002.xml"))]
    assert client.post(URL, json={"events": events}).status_code == 201
    assert "fallback:T1021.002" in alert_keys(client)


def test_the_watcher_ignores_the_scenario_label(client) -> None:
    client.post(URL, json={"sysmon_xml": xml_of("attacks/T1059.xml"), "scenario": "background"})  # a lie
    assert "fallback:T1059" in alert_keys(client)


def test_normal_activity_raises_no_alert(client) -> None:
    client.post(URL, json={"sysmon_xml": xml_of("background/" + sorted(p.name for p in (REPLAY_DIR / "background").glob("*.xml"))[0], 100)})
    assert client.get("/api/v1/alerts").json() == []


def test_a_watcher_failure_does_not_lose_the_event(client, replay_service) -> None:
    async def boom(*_):
        raise RuntimeError("watcher is broken")

    replay_service.pipeline._on_event = boom
    assert client.post(URL, json={"sysmon_xml": background_xml(2)}).status_code == 201
    assert stored_count(client) == 2


def test_ingest_and_replay_share_one_pipeline(client, replay_service) -> None:
    client.post(URL, json={"sysmon_xml": background_xml(2)})
    run = client.post("/api/v1/replay/scenario", json={"scenario": "T1021.002", "speed": 100_000, "min_duration_seconds": 0}).json()
    assert wait_until(lambda: replay_service.runs[run["run_id"]].status == "done")
    assert stored_count(client) == 2 + run["events"]  # one table, one stream


# --- invalid input: 4xx, and nothing stored -------------------------------------------------


def bad_request_cases() -> list:
    one = [e.model_dump(mode="json") for e in normalize_text(background_xml(1))][0]
    good = raw_events("attacks/T1021.002.xml", 1)[0]
    return [
        pytest.param({}, id="empty body"),
        pytest.param({"events": [one], "sysmon_xml": good}, id="both sources"),
        pytest.param({"events": []}, id="no events"),
        pytest.param({"sysmon_xml": "   "}, id="blank xml"),
        pytest.param({"sysmon_xml": "hello, not xml"}, id="no event elements"),
        pytest.param({"sysmon_xml": "<Event><System></Event>"}, id="broken xml"),
        pytest.param({"sysmon_xml": good + "\n<Event><System></Event>"}, id="a good event then a broken one"),
        pytest.param({"sysmon_xml": "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 12\n"}, id="git lfs pointer"),
        pytest.param({"events": [{**one, "host": ""}]}, id="empty host"),
        pytest.param({"events": [{k: v for k, v in one.items() if k != "raw"}]}, id="missing raw"),
        pytest.param({"events": [{**one, "timestamp": "2026-12-10T10:00:00"}]}, id="timestamp without a timezone"),
        pytest.param({"events": [{**one, "event_id": -1}]}, id="negative EventID"),
        pytest.param({"events": [one, {**one}]}, id="same id twice"),
        pytest.param({"events": [{**one, "id": str(uuid4())} for _ in range(MAX_EVENTS + 1)]}, id="too many json events"),
        pytest.param({"sysmon_xml": "\n".join([good] * (MAX_EVENTS + 1))}, id="too many xml events"),
        pytest.param({"sysmon_xml": background_xml(1), "scenario": "x" * 65}, id="label too long"),
        pytest.param([1, 2, 3], id="not an object"),
    ]


@pytest.mark.parametrize("body", bad_request_cases())
def test_invalid_input_is_rejected_and_nothing_is_stored(client, body) -> None:
    res = client.post(URL, json=body)
    assert res.status_code == 422, res.text
    assert stored_count(client) == 0
    assert client.get("/api/v1/alerts").json() == []


def test_the_error_names_the_bad_event(client) -> None:
    good = raw_events("attacks/T1021.002.xml", 2)
    res = client.post(URL, json={"sysmon_xml": "\n".join([good[0], good[1], "<Event><System></Event>"])})
    assert res.status_code == 422
    assert "event 3" in res.json()["detail"]


def test_an_event_that_is_already_stored_is_a_conflict(client) -> None:
    events = [e.model_dump(mode="json") for e in normalize_text(background_xml(2))]
    assert client.post(URL, json={"events": events}).status_code == 201
    fresh = {**events[0], "id": str(uuid4())}
    res = client.post(URL, json={"events": [fresh, events[1]]})  # one new, one repeated
    assert res.status_code == 409
    assert stored_count(client) == 2  # the new one was not stored either: all or nothing


def test_the_largest_allowed_batch_goes_through(client) -> None:
    template = next(normalize_text(raw_events("attacks/T1059.xml", 1)[0])).model_dump(mode="json")
    events = [{**template, "id": str(uuid4())} for _ in range(MAX_EVENTS)]
    res = client.post(URL, json={"events": events})
    assert res.status_code == 201 and res.json()["stored"] == MAX_EVENTS
