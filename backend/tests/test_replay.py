"""Replay pacing, the event hub, and the replay -> database -> API -> WebSocket flow."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from app.services.event_hub import EventHub
from app.services.replay_service import MAX_GAP_SECONDS, plan_delays
from tests.conftest import wait_until

FAST = {"speed": 100_000, "min_duration_seconds": 0}


# --- pacing (no database) ---------------------------------------------------------


def test_delays_follow_original_gaps_divided_by_speed() -> None:
    assert plan_delays([0, 10, 12, 12], speed=10) == pytest.approx([0, 1.0, 0.2, 0.0])


def test_a_long_gap_is_capped() -> None:
    assert plan_delays([0, 600], speed=1) == [0.0, MAX_GAP_SECONDS]


def test_short_attack_is_stretched_to_the_minimum_duration() -> None:
    original = plan_delays([0, 0.1, 0.4, 1.0], speed=10)
    delays = plan_delays([0, 0.1, 0.4, 1.0], speed=10, min_duration=8)
    assert sum(delays) == pytest.approx(8)
    assert delays[0] == 0
    pauses = [d - o for d, o in zip(delays[1:], original[1:])]
    assert pauses == pytest.approx([pauses[0]] * 3)  # the same pause added before every event...
    assert delays[2] - delays[1] == pytest.approx(original[2] - original[1])  # ...so the rhythm is kept


def test_a_burst_is_spread_out_not_left_as_a_blob() -> None:
    # 100 events within 20 ms, then one 3 s later (like the LSASS slice): no multi-second silence in the middle
    times = [i * 0.0002 for i in range(100)] + [3.0]
    delays = plan_delays(times, speed=10, min_duration=8)
    assert max(delays) < 0.5 and sum(delays) == pytest.approx(8)


def test_stretch_with_no_gaps_spreads_evenly() -> None:
    assert plan_delays([5, 5, 5, 5], speed=10, min_duration=3) == pytest.approx([0, 1, 1, 1])


def test_long_attack_is_not_changed_by_the_minimum() -> None:
    assert sum(plan_delays([0, 40, 80], speed=1, min_duration=3)) == pytest.approx(2 * MAX_GAP_SECONDS)


def test_delays_edge_cases() -> None:
    assert plan_delays([], speed=10) == []
    assert plan_delays([7], speed=10, min_duration=5) == [0.0]


# --- hub (no database) ------------------------------------------------------------


def test_hub_delivers_to_every_client_and_drops_oldest_when_full() -> None:
    async def run() -> None:
        hub = EventHub(queue_size=2)
        a, b = hub.subscribe(), hub.subscribe()
        for i in range(3):
            hub.publish("log", {"n": i})
        assert [a.get_nowait()["data"]["n"] for _ in range(2)] == [1, 2]  # 0 was dropped
        assert b.qsize() == 2
        hub.unsubscribe(a)
        hub.publish("log", {"n": 9})
        assert a.empty() and hub.client_count == 1

    asyncio.run(run())


# --- API without a database ---------------------------------------------------------


def test_scenarios_are_listed_from_the_manifest(api_client) -> None:
    res = api_client.get("/api/v1/replay/scenarios")
    assert res.status_code == 200
    by_id = {s["scenario"]: s for s in res.json()}
    assert set(by_id) == {"T1003.001", "T1021.002", "T1033", "T1053.005", "T1055", "T1059"}
    assert by_id["T1003.001"]["expected_route"] == "auto" and by_id["T1033"]["expected_route"] == "dismiss"
    assert by_id["T1055"]["anchor"] == "fallback"


def test_unknown_scenario_is_a_404_that_lists_the_known_ones(api_client) -> None:
    res = api_client.post("/api/v1/replay/scenario", json={"scenario": "T9999"})
    assert res.status_code == 404
    assert "T1003.001" in res.json()["detail"]


@pytest.mark.parametrize("body", [{}, {"scenario": "T1033", "speed": 0}, {"scenario": "T1033", "min_duration_seconds": -1}])
def test_bad_requests_are_422(api_client, body: dict) -> None:
    assert api_client.post("/api/v1/replay/scenario", json=body).status_code == 422


def test_cors_allows_the_vite_dev_server(api_client) -> None:
    res = api_client.options(
        "/api/v1/logs",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
    )
    assert res.headers["access-control-allow-origin"] == "http://localhost:5173"


# --- replay -> database -> API -> WebSocket (needs PostgreSQL) ------------------------


def run_and_wait(client, replay_service, scenario: str, **body) -> dict:
    res = client.post("/api/v1/replay/scenario", json={"scenario": scenario, **(FAST | body)})
    assert res.status_code == 202, res.text
    run = res.json()
    assert wait_until(lambda: replay_service.runs[run["run_id"]].status != "running"), "replay did not finish"
    assert replay_service.runs[run["run_id"]].status == "done", replay_service.runs[run["run_id"]].error
    return run


def test_replay_saves_every_event_restamped(client, replay_service) -> None:
    before = datetime.now(UTC)
    run = run_and_wait(client, replay_service, "T1021.002")
    assert run["events"] == 10 and run["status"] == "running"  # status at the time of the request

    page = client.get("/api/v1/logs").json()
    assert page["total"] == 10 and len(page["items"]) == 10
    for item in page["items"]:
        ts = datetime.fromisoformat(item["timestamp"])
        assert before - timedelta(seconds=1) <= ts <= datetime.now(UTC) + timedelta(seconds=1)  # replay time, not 2021
        assert item["parsed"]["OriginalTime"].startswith("2021-09-16")
        assert item["scenario"] == "T1021.002" and item["host"] == run["host"]
        assert item["message"].startswith("win-dc-469  Process create:")
        assert "raw" not in item  # the XML stays in the database
    assert sum(1 for i in page["items"] if i["alert_id"]) == 2  # only the two PsExec events are flagged
    stamps = [item["timestamp"] for item in page["items"]]
    assert stamps == sorted(stamps, reverse=True)  # newest first


def test_replayed_events_arrive_on_the_websocket_in_order(client, replay_service) -> None:
    with client.websocket_connect("/api/v1/ws/events") as ws:
        run = client.post("/api/v1/replay/scenario", json={"scenario": "T1021.002", **FAST}).json()
        messages = []
        while sum(1 for m in messages if m["type"] == "log") < run["events"]:
            messages.append(ws.receive_json())  # alert messages are mixed in; see test_watcher.py
    messages = [m for m in messages if m["type"] == "log"]
    assert len(messages) == run["events"]
    times = [m["data"]["parsed"]["OriginalTime"] for m in messages]
    assert times == sorted(times)  # original order kept
    assert wait_until(lambda: replay_service.runs[run["run_id"]].status == "done")
    stored = {item["id"] for item in client.get("/api/v1/logs").json()["items"]}
    assert {m["data"]["id"] for m in messages} == stored  # what was streamed is what was saved


def test_pacing_is_real(client, replay_service) -> None:
    started = datetime.now(UTC)
    run_and_wait(client, replay_service, "T1021.002", speed=100, min_duration_seconds=1.0)
    elapsed = (datetime.now(UTC) - started).total_seconds()
    assert 0.9 <= elapsed < 5, elapsed
    stamps = sorted(datetime.fromisoformat(i["timestamp"]) for i in client.get("/api/v1/logs").json()["items"])
    assert (stamps[-1] - stamps[0]).total_seconds() >= 0.9  # events were spread over time, not dumped at once


def test_two_runs_overlap_without_losing_events(client, replay_service) -> None:
    a = client.post("/api/v1/replay/scenario", json={"scenario": "T1021.002", **FAST}).json()
    b = client.post("/api/v1/replay/scenario", json={"scenario": "T1033", **FAST}).json()
    assert wait_until(lambda: all(replay_service.runs[r["run_id"]].status == "done" for r in (a, b)))
    assert client.get("/api/v1/logs?limit=1").json()["total"] == a["events"] + b["events"]


def test_a_failing_database_marks_the_run_failed_and_nothing_crashes(api_client, replay_service, monkeypatch) -> None:
    def boom(_event):
        raise RuntimeError("database is down")

    monkeypatch.setattr(replay_service.pipeline, "persist", boom)
    run = api_client.post("/api/v1/replay/scenario", json={"scenario": "T1021.002", **FAST}).json()
    assert wait_until(lambda: replay_service.runs[run["run_id"]].status == "failed")
    assert "database is down" in replay_service.runs[run["run_id"]].error
    assert api_client.get("/health").status_code == 200


# --- GET /logs filters ----------------------------------------------------------------


@pytest.fixture
def two_scenarios(client, replay_service):
    run_and_wait(client, replay_service, "T1021.002")
    run_and_wait(client, replay_service, "T1033")
    return client


def test_logs_filters(two_scenarios) -> None:
    c = two_scenarios
    get = lambda **p: c.get("/api/v1/logs", params={"limit": 1000, **p}).json()  # noqa: E731
    assert get()["total"] == 235
    assert get(scenario="T1021.002")["total"] == 10
    assert get(host="win-dc-875.attackrange.local")["total"] == 225
    assert get(event_id=1)["total"] == sum(1 for i in get()["items"] if i["event_id"] == 1)
    hits = get(q="WHOAMI")  # case-insensitive, matches the process path or the command line
    assert hits["total"] >= 2
    for i in hits["items"]:  # the match may be the process, command line or a process-access target
        text = " ".join([i["process"] or "", i["parent_process"] or "", i["command_line"] or "", i["parsed"].get("TargetImage", "")])
        assert "whoami" in text.lower()
    assert sum(1 for i in hits["items"] if i["event_id"] == 1 and "whoami.exe" in (i["process"] or "").lower()) >= 2
    assert get(q="psexec")["total"] >= 2
    assert get(q="%%%%no-such-thing")["total"] == 0  # LIKE wildcards are escaped
    assert get(q="nothing-matches-this-zzz")["items"] == []


def test_logs_limit_and_total(two_scenarios) -> None:
    page = two_scenarios.get("/api/v1/logs?limit=5").json()
    assert len(page["items"]) == 5 and page["total"] == 235
    assert two_scenarios.get("/api/v1/logs?limit=0").status_code == 422
    assert two_scenarios.get("/api/v1/logs?limit=1001").status_code == 422
