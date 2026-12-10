"""The replay loop: POST /replay/start, /stop and GET /replay/status (background slices with attacks mixed in)."""

import asyncio
from collections import Counter

import pytest
import yaml

from app.schemas.replay import ReplayStartRequest
from app.services.event_pipeline import REPLAY_DIR
from tests.conftest import wait_until

MANIFEST = yaml.safe_load((REPLAY_DIR / "manifest.yaml").read_text(encoding="utf-8"))
BACKGROUND_EVENTS = [b["events"] for b in MANIFEST["background"]]
ATTACK_EVENTS = {s["scenario"]: s["events"] for s in MANIFEST["scenarios"]}
FAST = {"speed": 100_000, "attack_min_duration_seconds": 0}


def status(client) -> dict:
    return client.get("/api/v1/replay/status").json()


def finished(client) -> bool:
    return status(client)["state"] != "running"


def scenarios_stored(client) -> Counter:
    items = client.get("/api/v1/logs?limit=1000").json()["items"]
    return Counter(i["scenario"] for i in items)


def test_status_is_idle_before_anything_starts(api_client) -> None:
    s = status(api_client)
    assert s["running"] is False and s["state"] == "idle" and s["slices_played"] == 0


def test_attacks_are_mixed_in_after_every_n_background_slices(client) -> None:
    res = client.post("/api/v1/replay/start", json={**FAST, "attack_every_slices": 3, "scenarios": ["T1021.002"], "max_slices": 4})
    assert res.status_code == 202 and res.json()["running"] is True
    assert wait_until(lambda: finished(client))
    s = status(client)
    assert s["state"] == "done" and s["running"] is False
    assert (s["slices_played"], s["attacks_played"], s["last_attack"]) == (4, 1, "T1021.002")  # 3 background, then the attack
    assert s["events_played"] == sum(BACKGROUND_EVENTS[:3]) + ATTACK_EVENTS["T1021.002"]
    stored = scenarios_stored(client)
    assert stored["background"] == sum(BACKGROUND_EVENTS[:3]) and stored["T1021.002"] == ATTACK_EVENTS["T1021.002"]


def test_the_watcher_sees_the_mix_background_is_quiet_attack_alerts(client) -> None:
    client.post("/api/v1/replay/start", json={**FAST, "attack_every_slices": 2, "scenarios": ["T1021.002"], "max_slices": 3})
    assert wait_until(lambda: finished(client))
    alerts = client.get("/api/v1/alerts").json()
    assert {a["technique_id"] for a in alerts} == {"T1021.002"}  # only the attack slice raised anything


def test_attack_every_zero_means_background_only(client) -> None:
    client.post("/api/v1/replay/start", json={**FAST, "attack_every_slices": 0, "max_slices": 4})
    assert wait_until(lambda: finished(client))
    s = status(client)
    assert s["attacks_played"] == 0 and s["slices_played"] == 4
    assert set(scenarios_stored(client)) == {"background"}
    assert client.get("/api/v1/alerts").json() == []


def test_the_loop_cycles_through_the_scenarios_in_order(client) -> None:
    client.post("/api/v1/replay/start", json={**FAST, "attack_every_slices": 1, "scenarios": ["T1021.002", "T1059"], "max_slices": 6})
    assert wait_until(lambda: finished(client))
    assert status(client)["attacks_played"] == 3
    stored = scenarios_stored(client)
    assert stored["T1021.002"] == 2 * ATTACK_EVENTS["T1021.002"] and stored["T1059"] == ATTACK_EVENTS["T1059"]


def test_only_one_loop_at_a_time_and_it_can_be_restarted_after_a_stop(client) -> None:
    assert client.post("/api/v1/replay/start", json={"speed": 1}).status_code == 202
    again = client.post("/api/v1/replay/start", json={"speed": 1})
    assert again.status_code == 409 and "already running" in again.json()["detail"]
    assert status(client)["running"] is True  # the first loop was not disturbed

    stopped = client.post("/api/v1/replay/stop").json()
    assert stopped["running"] is False and stopped["state"] == "stopped"
    assert client.post("/api/v1/replay/start", json={"speed": 1}).status_code == 202  # free again
    client.post("/api/v1/replay/stop")


def test_a_running_loop_reports_progress_and_stop_keeps_what_was_played(client) -> None:
    client.post("/api/v1/replay/start", json={"speed": 1})  # real time: ~2 events/s
    assert wait_until(lambda: status(client)["events_played"] >= 2)
    running = status(client)
    assert running["running"] is True and running["speed"] == 1 and running["current"].startswith("background")
    assert running["started_at"] and len(running["scenarios"]) == len(ATTACK_EVENTS)

    final = client.post("/api/v1/replay/stop").json()
    assert final["state"] == "stopped" and final["current"] is None
    assert client.get("/api/v1/logs?limit=1").json()["total"] == final["events_played"]  # stored == played, nothing lost or extra
    assert status(client)["events_played"] == final["events_played"]  # and it really stopped


def test_stop_is_safe_when_nothing_is_running(api_client) -> None:
    res = api_client.post("/api/v1/replay/stop")
    assert res.status_code == 200 and res.json()["running"] is False
    assert api_client.post("/api/v1/replay/stop").status_code == 200


def test_start_with_no_body_uses_the_defaults(client) -> None:
    res = client.post("/api/v1/replay/start")
    assert res.status_code == 202
    s = res.json()
    assert s["speed"] == 1.0 and s["attack_every_slices"] == 3 and set(s["scenarios"]) == set(ATTACK_EVENTS)
    client.post("/api/v1/replay/stop")


@pytest.mark.parametrize(
    "body",
    [{"speed": 0}, {"speed": -1}, {"attack_every_slices": -1}, {"scenarios": []}, {"max_slices": 0}, {"attack_min_duration_seconds": -5}],
)
def test_bad_settings_are_rejected(api_client, body) -> None:
    assert api_client.post("/api/v1/replay/start", json=body).status_code == 422
    assert status(api_client)["state"] == "idle"  # nothing started


def test_an_unknown_scenario_is_a_404_that_lists_the_known_ones(api_client) -> None:
    res = api_client.post("/api/v1/replay/start", json={"scenarios": ["T1059", "T9999"]})
    assert res.status_code == 404 and "T9999" in res.json()["detail"] and "T1003.001" in res.json()["detail"]
    assert status(api_client)["state"] == "idle"


def test_a_single_scenario_can_run_while_the_loop_plays(client, replay_service) -> None:
    client.post("/api/v1/replay/start", json={"speed": 1, "attack_every_slices": 0})
    run = client.post("/api/v1/replay/scenario", json={"scenario": "T1021.002", "speed": 100_000, "min_duration_seconds": 0}).json()
    assert wait_until(lambda: replay_service.runs[run["run_id"]].status == "done")
    assert wait_until(lambda: scenarios_stored(client)["T1021.002"] == run["events"])
    assert status(client)["running"] is True  # the loop carried on
    client.post("/api/v1/replay/stop")


def test_a_failing_database_marks_the_loop_failed_and_it_can_be_started_again(client, replay_service, monkeypatch) -> None:
    def boom(_event):
        raise RuntimeError("database is down")

    monkeypatch.setattr(replay_service.pipeline, "persist", boom)
    client.post("/api/v1/replay/start", json={**FAST, "max_slices": 2})
    assert wait_until(lambda: finished(client))
    s = status(client)
    assert s["state"] == "failed" and "database is down" in s["error"] and s["running"] is False
    assert client.get("/health").status_code == 200

    monkeypatch.undo()
    assert client.post("/api/v1/replay/start", json={**FAST, "max_slices": 1}).status_code == 202
    assert wait_until(lambda: finished(client))
    assert status(client)["state"] == "done"


def test_shutdown_stops_the_loop(clean_db, replay_service) -> None:
    async def scenario() -> None:
        st = replay_service.start_loop(ReplayStartRequest(speed=1))
        await asyncio.sleep(0.3)
        assert st.state == "running"
        await replay_service.shutdown()
        assert st.task is not None and st.task.done() and st.state == "stopped"

    asyncio.run(scenario())
