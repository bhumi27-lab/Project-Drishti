"""Watcher-lite: detections per slice, alert correlation, /alerts and the WebSocket 'alert' events."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest
from app.ingest.normalize import normalize_file
from app.services.log_service import save_event
from app.services.event_pipeline import REPLAY_DIR
from tests.conftest import wait_until

MANIFEST = yaml.safe_load((REPLAY_DIR / "manifest.yaml").read_text(encoding="utf-8"))
FAST = {"speed": 100_000, "min_duration_seconds": 0}

# What the recordings really contain (see data/replay/manifest.yaml). The extras are real: the
# Atomic Red Team harness runs encoded PowerShell and whoami around the other tests.
EXPECTED = {
    "T1003.001": {"sigma:t1003_lsass_memdump.yml", "sigma:t1003_lsass_comsvcs.yml"},
    "T1021.002": {"fallback:T1021.002"},
    "T1033": {"sigma:t1033_whoami.yml", "fallback:T1033", "fallback:T1059"},
    "T1053.005": {"sigma:t1053_schtasks.yml", "sigma:t1033_whoami.yml", "fallback:T1033", "fallback:T1059"},
    "T1055": {"fallback:T1055", "sigma:t1003_lsass_memdump.yml"},
    "T1059": {"fallback:T1059"},
}


@pytest.fixture
def pure_watcher(sigma_rules) -> WatcherLite:
    """Detection only: no database needed."""
    return WatcherLite(None, None, sigma_rules, fallback_techniques_from_manifest(REPLAY_DIR))  # type: ignore[arg-type]


def detections(w: WatcherLite, rel: str, **kw) -> set[str]:
    return {d.key for e in normalize_file(REPLAY_DIR / rel, **kw) for d in w.detect(e)}


# --- detection (no database) -----------------------------------------------------


@pytest.mark.parametrize("scenario", sorted(EXPECTED))
def test_each_attack_is_detected(pure_watcher: WatcherLite, scenario: str) -> None:
    rel = next(s["file"] for s in MANIFEST["scenarios"] if s["scenario"] == scenario)
    found = {("fallback:" + k.split(":")[1]) if k.startswith("fallback:") else "sigma:" + k for k in detections(pure_watcher, rel)}
    assert found == EXPECTED[scenario]


def test_normal_background_raises_nothing(pure_watcher: WatcherLite) -> None:
    for b in MANIFEST["background"]:
        assert detections(pure_watcher, b["file"]) == set(), b["file"]


def test_detection_ignores_the_scenario_label(pure_watcher: WatcherLite) -> None:
    """The label is the answer key. Wrong or missing labels must not change what is detected."""
    rel = "attacks/T1059.xml"
    assert detections(pure_watcher, rel, scenario=None) == detections(pure_watcher, rel, scenario="background")


def test_fallbacks_only_for_techniques_the_manifest_lists(sigma_rules) -> None:
    assert fallback_techniques_from_manifest(REPLAY_DIR) == {"T1021.002", "T1033", "T1055", "T1059"}
    w = WatcherLite(None, None, sigma_rules, fallback_techniques=())  # type: ignore[arg-type]
    assert detections(w, "attacks/T1059.xml") == set()  # no Sigma rule loads for it, and fallback is off


def test_detection_details(pure_watcher: WatcherLite) -> None:
    by_key = {d.key: d for e in normalize_file(REPLAY_DIR / "attacks/T1003.001.xml") for d in pure_watcher.detect(e)}
    comsvcs = by_key["t1003_lsass_comsvcs.yml"]
    assert (comsvcs.detection, comsvcs.severity, comsvcs.technique_id, comsvcs.rule_file) == (
        "sigma", "high", "T1003.001", "t1003_lsass_comsvcs.yml",
    )
    assert comsvcs.technique_name == "OS Credential Dumping: LSASS Memory" and "Lsass" in comsvcs.rule_title
    fb = {d.key: d for e in normalize_file(REPLAY_DIR / "attacks/T1059.xml") for d in pure_watcher.detect(e)}["fallback:T1059"]
    assert (fb.detection, fb.severity, fb.rule_file, fb.technique_id) == ("fallback", "high", None, "T1059")


# --- alerts through the full flow (needs PostgreSQL) -------------------------------


def run_and_wait(client, replay_service, scenario: str) -> dict:
    run = client.post("/api/v1/replay/scenario", json={"scenario": scenario, **FAST}).json()
    assert wait_until(lambda: replay_service.runs[run["run_id"]].status != "running")
    assert replay_service.runs[run["run_id"]].status == "done", replay_service.runs[run["run_id"]].error
    return run


def test_repeated_hits_become_one_alert_and_flag_their_logs(client, replay_service) -> None:
    run_and_wait(client, replay_service, "T1059")
    alerts = client.get("/api/v1/alerts").json()
    assert len(alerts) == 1
    a = alerts[0]
    assert (a["detection"], a["severity"], a["technique_id"], a["status"]) == ("fallback", "high", "T1059", "new")
    assert a["rule_file"] is None and a["anomaly_score"] is None and a["scenario"] == "T1059"
    assert a["hit_count"] == 13 and len(a["event_ids"]) == 13
    assert a["host"] == "win-dc-974.attackrange.local"
    assert datetime.fromisoformat(a["first_seen"]) <= datetime.fromisoformat(a["last_seen"])

    flagged = client.get("/api/v1/logs", params={"alert_id": a["id"], "limit": 1000}).json()
    assert flagged["total"] == 13 and {i["id"] for i in flagged["items"]} == set(a["event_ids"])
    assert client.get("/api/v1/logs", params={"limit": 1000}).json()["total"] == 250  # the rest stay unflagged


def test_sigma_attack_raises_one_alert_per_rule(client, replay_service) -> None:
    run_and_wait(client, replay_service, "T1003.001")
    by_rule = {a["rule_file"]: a for a in client.get("/api/v1/alerts").json()}
    assert set(by_rule) == {"t1003_lsass_comsvcs.yml", "t1003_lsass_memdump.yml"}
    assert by_rule["t1003_lsass_comsvcs.yml"]["severity"] == "high" and by_rule["t1003_lsass_comsvcs.yml"]["hit_count"] == 2
    assert by_rule["t1003_lsass_memdump.yml"]["severity"] == "medium"
    assert all(a["detection"] == "sigma" and a["technique_id"] == "T1003.001" for a in by_rule.values())


def test_alert_events_arrive_on_the_websocket(client, replay_service) -> None:
    with client.websocket_connect("/api/v1/ws/events") as ws:
        client.post("/api/v1/replay/scenario", json={"scenario": "T1059", **FAST})
        messages = [ws.receive_json() for _ in range(250 + 13)]  # 250 logs, 13 alert updates
    alerts = [m["data"] for m in messages if m["type"] == "alert"]
    assert len(alerts) == 13 and {m["type"] for m in messages} == {"log", "alert"}
    assert [a["hit_count"] for a in alerts] == list(range(1, 14))  # first one opens it, the rest update it
    assert len({a["id"] for a in alerts}) == 1
    first_alert = next(i for i, m in enumerate(messages) if m["type"] == "alert")
    assert any(m["type"] == "log" for m in messages[:first_alert])  # logs stream first, the alert follows
    assert alerts[-1]["technique_id"] == "T1059" and alerts[-1]["detection"] == "fallback"


def test_a_late_hit_opens_a_new_alert(client, watcher) -> None:
    """Same host, same rule: 10 s apart merges, 61 s apart does not."""
    from app.db.session import SessionLocal

    event = next(e for e in normalize_file(REPLAY_DIR / "attacks/T1033.xml") if "whoami.exe" in (e.process or "").lower())
    t0 = datetime.now(UTC)

    async def feed() -> None:
        for gap in (0, 10, 71):  # seconds after the first hit
            ev = event.model_copy(update={"id": __import__("uuid").uuid4(), "timestamp": t0 + timedelta(seconds=gap)})
            with SessionLocal() as db:
                save_event(db, ev)
            await watcher.handle(ev)

    asyncio.run(feed())
    alerts = sorted(client.get("/api/v1/alerts", params={"technique": "T1033"}).json(), key=lambda a: a["first_seen"])
    by_rule: dict[str, list[int]] = {}
    for a in alerts:  # the whoami event trips the Sigma rule and the fallback check: each merges on its own
        by_rule.setdefault(a["rule_title"], []).append(a["hit_count"])
    assert by_rule and all(counts == [2, 1] for counts in by_rule.values()), by_rule


def test_alerts_filters(client, replay_service) -> None:
    run_and_wait(client, replay_service, "T1003.001")
    run_and_wait(client, replay_service, "T1059")
    run_and_wait(client, replay_service, "T1021.002")
    get = lambda **p: client.get("/api/v1/alerts", params=p).json()  # noqa: E731
    assert len(get()) == 4
    assert {a["severity"] for a in get(severity=["high"])} == {"high"} and len(get(severity=["high"])) == 2
    assert len(get(severity=["low", "medium"])) == 2
    assert len(get(detection="sigma")) == 2 and len(get(detection="fallback")) == 2
    assert [a["technique_id"] for a in get(technique="T1021.002")] == ["T1021.002"]
    assert len(get(host="WIN-DC-974")) == 1  # part of the name, any case
    assert get(status="closed") == [] and len(get(status="new")) == 4
    assert len(get(limit=2)) == 2
    seen = [a["last_seen"] for a in get()]
    assert seen == sorted(seen, reverse=True)  # newest first


def test_single_alert_and_bad_input(client, replay_service) -> None:
    run_and_wait(client, replay_service, "T1021.002")
    (a,) = client.get("/api/v1/alerts").json()
    assert client.get(f"/api/v1/alerts/{a['id']}").json() == a
    assert client.get("/api/v1/alerts/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/api/v1/alerts/not-a-uuid").status_code == 404
    assert client.get("/api/v1/alerts", params={"severity": "urgent"}).status_code == 422
    assert client.get("/api/v1/alerts", params={"limit": 0}).status_code == 422


def test_background_events_through_the_whole_flow_raise_no_alert(client, watcher, replay_service) -> None:
    from app.db.session import SessionLocal

    async def feed() -> None:
        for b in MANIFEST["background"]:
            for ev in normalize_file(REPLAY_DIR / b["file"], scenario="background"):
                with SessionLocal() as db:
                    save_event(db, ev)
                await watcher.handle(ev)

    asyncio.run(feed())
    assert client.get("/api/v1/alerts").json() == []
    assert client.get("/api/v1/logs", params={"limit": 1}).json()["total"] == sum(b["events"] for b in MANIFEST["background"])
