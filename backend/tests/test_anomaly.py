"""Watcher Tier 2: Isolation Forest features, training, the saved model, the score report, and alerts."""

import json
import math
from datetime import UTC, datetime, timedelta

import numpy as np
import pytest
import sklearn

from app.agents.anomaly import (
    FEATURES,
    WINDOW_SECONDS,
    AnomalyModel,
    Reference,
    WindowEvent,
    basename,
    evaluate,
    event_time,
    features,
    load_slices,
    shannon_entropy,
    train_on_background,
    window_at,
    windows,
)
from app.schemas.event import NormalizedEvent
from app.services.event_pipeline import ANOMALY_MODEL_PATH, REPLAY_DIR, load_anomaly_model

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def we(seconds: float, event_id: int = 10, image: str | None = "a.exe", parent: str | None = None,
       cmd: str | None = None, dst: str | None = None) -> WindowEvent:
    return WindowEvent(T0 + timedelta(seconds=seconds), event_id, image, parent, cmd, dst)


def row(window: list[WindowEvent], ref: Reference | None = None) -> dict[str, float]:
    return dict(zip(FEATURES, features(window, ref or Reference(frozenset(), frozenset())), strict=True))


# --- features --------------------------------------------------------------------------------


def test_entropy_and_basename() -> None:
    assert shannon_entropy("") == 0.0 and shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == 1.0 and shannon_entropy("abcd") == 2.0
    assert basename("C:\\Windows\\System32\\RunDLL32.EXE") == "rundll32.exe" and basename(None) is None


def test_event_time_is_the_sysmon_time_not_the_replay_time() -> None:
    e = NormalizedEvent(timestamp=datetime(2030, 1, 1, tzinfo=UTC), host="h", event_id=1, raw="<Event/>",
                        parsed={"OriginalTime": "2020-11-03T15:52:59.304521200Z"})
    assert event_time(e) == datetime(2020, 11, 3, 15, 52, 59, 304521, tzinfo=UTC)
    assert event_time(e.model_copy(update={"parsed": {}})) == datetime(2030, 1, 1, tzinfo=UTC)  # live ingest JSON
    assert event_time(e.model_copy(update={"parsed": {"OriginalTime": "yesterday"}})) == datetime(2030, 1, 1, tzinfo=UTC)


def test_feature_values() -> None:
    ref = Reference(frozenset({"a.exe", "cmd.exe", "explorer.exe"}), frozenset({("explorer.exe", "cmd.exe")}))
    window = [
        we(0), we(1, event_id=3, dst="10.0.0.1"), we(2, event_id=3, dst="10.0.0.1"), we(3, event_id=3, dst="10.0.0.2"),
        we(50, event_id=1, image="cmd.exe", parent="explorer.exe", cmd="cmd /c dir"),  # known pair
        we(56, event_id=1, image="evil.exe", parent="cmd.exe", cmd="evil.exe -x " + "Zq9" * 30),  # new image, new pair
        we(58, event_id=4),  # an id that is not counted on its own
    ]
    r = row(window, ref)
    assert r["events"] == pytest.approx(math.log1p(7))
    assert r["eid_1"] == pytest.approx(math.log1p(2)) and r["eid_3"] == pytest.approx(math.log1p(3))
    assert r["eid_10"] == pytest.approx(math.log1p(1)) and r["eid_other"] == pytest.approx(math.log1p(1))
    assert r["eid_8"] == 0.0
    assert r["dst_ips"] == pytest.approx(math.log1p(2))
    assert r["new_image_share"] == pytest.approx(1 / 3)  # evil.exe of {a, cmd, evil}
    assert r["rare_pair_share"] == pytest.approx(1 / 2)  # cmd->evil of {explorer->cmd, cmd->evil}
    assert r["max_cmd_len"] == pytest.approx(math.log1p(len("evil.exe -x " + "Zq9" * 30)))
    # the highest entropy of any command line (here the short one: the long one repeats itself)
    assert r["max_cmd_entropy"] == pytest.approx(max(shannon_entropy("cmd /c dir"), shannon_entropy("evil.exe -x " + "Zq9" * 30)))
    assert r["burst_5s"] == pytest.approx(math.log1p(2))  # 56 s and 58 s are within 5 s of the end


def test_an_empty_window_is_all_zero() -> None:
    assert set(row([]).values()) == {0.0}


def test_windows_end_at_each_event_and_reach_back_60_seconds() -> None:
    events = [we(s) for s in (0, 30, 60, 61, 200)]
    sizes = [len(w) for w in windows(events)]
    assert sizes == [1, 2, 3, 3, 1]  # at 61 s the event at 0 s is 61 s old
    buffer = list(reversed(events))  # any order
    assert window_at(buffer, events[3].time) == [events[3], events[2], events[1]]
    assert window_at(buffer, T0 - timedelta(seconds=1)) == []
    assert WINDOW_SECONDS == 60.0


# --- the model -------------------------------------------------------------------------------


@pytest.fixture(scope="session")
def trained() -> AnomalyModel:
    return train_on_background(REPLAY_DIR)


@pytest.fixture(scope="session")
def report(trained: AnomalyModel, sigma_rules) -> dict:
    from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest

    watcher = WatcherLite(None, None, sigma_rules, fallback_techniques_from_manifest(REPLAY_DIR))  # type: ignore[arg-type]
    return evaluate(REPLAY_DIR, trained, lambda e: bool(watcher.detect(e)))


def background_windows() -> list[list[WindowEvent]]:
    out: list[list[WindowEvent]] = []
    for _, events in load_slices(REPLAY_DIR, "background"):
        out += windows([WindowEvent.of(e) for e in events])
    return out


def test_trained_only_on_the_background(trained: AnomalyModel) -> None:
    files = trained.meta["trained_on"]
    assert files and all(f.startswith("background/") for f in files)
    assert trained.meta["windows"] == 1620 and trained.meta["slices"] == 7  # one window per background event


def test_training_is_deterministic(trained: AnomalyModel) -> None:
    sample = background_windows()[::50]
    assert np.array_equal(trained.score_windows(sample), train_on_background(REPLAY_DIR).score_windows(sample))


def test_scores_are_between_0_and_1(trained: AnomalyModel) -> None:
    scores = trained.score_windows(background_windows())
    assert ((scores > 0) & (scores < 1)).all()
    assert trained.score_window([]) == 0.0


def test_save_and_load_round_trip(trained: AnomalyModel, tmp_path) -> None:
    path = tmp_path / "m.joblib"
    trained.save(path)
    loaded = AnomalyModel.load(path)
    sample = background_windows()[::40]
    assert np.array_equal(loaded.score_windows(sample), trained.score_windows(sample))
    assert loaded.reference == trained.reference and loaded.window_seconds == trained.window_seconds


def test_a_model_with_other_features_is_refused(trained: AnomalyModel, tmp_path) -> None:
    import joblib

    path = tmp_path / "old.joblib"
    trained.save(path)
    data = joblib.load(path)
    joblib.dump({**data, "features": ("events",)}, path)
    with pytest.raises(ValueError, match="other features"):
        AnomalyModel.load(path)
    assert load_anomaly_model(path) is None  # the app runs on without Tier 2
    assert load_anomaly_model(tmp_path / "missing.joblib") is None


def test_training_needs_two_slices() -> None:
    with pytest.raises(ValueError, match="two background slices"):
        AnomalyModel.train([[we(0)]])


def test_the_committed_model_is_current(trained: AnomalyModel) -> None:
    """data/models/watcher_iforest.joblib is what scripts/train_iforest.py makes today."""
    committed = load_anomaly_model()
    assert committed is not None, "run scripts/train_iforest.py"
    if committed.meta["sklearn"] != sklearn.__version__:
        pytest.skip(f"model built with scikit-learn {committed.meta['sklearn']}, this is {sklearn.__version__}")
    sample = background_windows()[::25]
    assert np.allclose(committed.score_windows(sample), trained.score_windows(sample))


# --- attack slices vs background -----------------------------------------------------------------


def test_every_attack_scores_above_ordinary_background(report: dict) -> None:
    held_out = report["background_held_out"]
    at_alert = {s: a["at_detections_max"] for s, a in report["attacks"].items()}
    assert set(at_alert) == {"T1003.001", "T1021.002", "T1033", "T1053.005", "T1055", "T1059"}
    for scenario, score in at_alert.items():
        assert score > held_out["median"] + 0.05, (scenario, score, held_out)
    assert np.mean(list(at_alert.values())) > held_out["p95"]
    # held-out background is the fair baseline: it scores higher than in-sample
    assert report["background_held_out"]["median"] > report["background_in_sample"]["median"]


def test_the_report_on_disk_matches(report: dict) -> None:
    info = json.loads(ANOMALY_MODEL_PATH.with_suffix(".json").read_text(encoding="utf-8"))
    if info["sklearn"] != sklearn.__version__:
        pytest.skip("report built with another scikit-learn")
    assert info["features"] == list(FEATURES) and info["report"] == report


# --- alerts get the score (PostgreSQL) -----------------------------------------------------------


@pytest.fixture
def watcher(hub, sigma_rules, trained):  # overrides conftest's: this one has Tier 2 on
    from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest
    from app.db.session import SessionLocal

    return WatcherLite(SessionLocal, hub, sigma_rules, fallback_techniques_from_manifest(REPLAY_DIR), anomaly=trained)


def test_a_replayed_attack_alert_carries_its_anomaly_score(client, replay_service, report) -> None:
    from tests.test_watcher import run_and_wait

    run_and_wait(client, replay_service, "T1003.001")
    (a,) = client.get("/api/v1/alerts").json()
    # the alert keeps the highest window score of its events: the same number the offline report gives,
    # although the replay re-stamped every event (windows use the Sysmon time)
    assert a["anomaly_score"] == pytest.approx(report["attacks"]["T1003.001"]["at_detections_max"], abs=1e-4)


def test_without_a_model_alerts_keep_a_null_score(client, hub, sigma_rules) -> None:
    import asyncio

    from app.agents.watcher import WatcherLite
    from app.db.session import SessionLocal
    from app.ingest.normalize import normalize_file
    from app.services.log_service import save_event

    plain = WatcherLite(SessionLocal, hub, sigma_rules)
    event = next(e for e in normalize_file(REPLAY_DIR / "attacks/T1033.xml") if plain.detect(e))
    with SessionLocal() as db:
        save_event(db, event)
    asyncio.run(plain.handle(event))
    (a,) = client.get("/api/v1/alerts").json()
    assert a["anomaly_score"] is None and plain.anomaly_score(event) is None
