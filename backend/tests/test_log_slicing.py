from pathlib import Path

import pytest
import yaml

from app.ingest.normalize import normalize_file
from app.ingest.slicing import (
    EventMeta,
    SigmaRules,
    anchor_weights,
    is_suspicious,
    load_sigma_rules,
    pick_attack_slice,
    pick_background_slices,
)

ROOT = Path(__file__).resolve().parents[2]
REPLAY = ROOT / "data" / "replay"
RULES_DIR = ROOT / "backend" / "app" / "scan_service" / "Rules"


def meta(idx: int, t: float, host: str = "h1", eid: int = 1, size: int = 1000, **kw) -> EventMeta:
    return EventMeta(idx=idx, t=t, ts="", host=host, event_id=eid, record_id=str(idx), size=size, **kw)


# --- predicates -----------------------------------------------------------------


@pytest.mark.parametrize(
    "event",
    [
        {"EventID": "1", "Image": r"C:\PSTools\PsExec.exe"},
        {"EventID": "1", "Image": r"C:\Windows\system32\whoami.exe"},
        {"EventID": "8", "SourceImage": r"C:\Users\a\Desktop\artifact.exe", "TargetImage": r"C:\Windows\System32\gpupdate.exe"},
        {"EventID": "1", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
         "CommandLine": "powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgAGQAOQBhAGIA"},
        {"EventID": "1", "Image": r"C:\Users\Administrator\Desktop\beacon.exe", "ParentImage": r"C:\Windows\explorer.exe"},
        {"EventID": "1", "Image": r"C:\Windows\Temp\x.exe"},
        {"EventID": "1", "Image": r"C:\Windows\System32\cmd.exe", "CommandLine": r"cmd /c C:\AtomicRedTeam\atomics\T1003\x.bat"},
    ],
)
def test_suspicious_events(event: dict[str, str]) -> None:
    assert is_suspicious(event)


@pytest.mark.parametrize(
    "event",
    [
        {"EventID": "1", "Image": r"C:\Program Files\SplunkUniversalForwarder\bin\splunk-admon.exe", "ParentImage": r"C:\Windows\System32\services.exe"},
        {"EventID": "10", "SourceImage": r"C:\Windows\System32\csrss.exe", "TargetImage": r"C:\Windows\System32\lsass.exe"},
        {"EventID": "13", "Image": "System"},
        {"EventID": "1", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\notepowershell.exe", "CommandLine": "-ExecutionPolicy Bypass"},
    ],
)
def test_normal_events_are_not_suspicious(event: dict[str, str]) -> None:
    assert not is_suspicious(event)


# --- anchors --------------------------------------------------------------------


def test_anchors_prefer_own_sigma_rules() -> None:
    rules = SigmaRules(matchers=[], levels={"t1003_a.yml": 3, "t1003_b.yml": 2, "t1055_x.yml": 3}, loaded=[], failed=[])
    metas = [
        meta(0, 0, rules=("t1003_a.yml", "t1003_b.yml")),
        meta(1, 1, rules=("t1055_x.yml",)),  # another scenario's rule: ignored
        meta(2, 2, fallback=frozenset({"T1003.001"})),
    ]
    assert anchor_weights(metas, "T1003.001", rules) == ({0: 3}, "sigma")


def test_anchors_fall_back_without_sigma_hits() -> None:
    rules = SigmaRules(matchers=[], levels={}, loaded=[], failed=[])
    metas = [meta(0, 0), meta(1, 1, fallback=frozenset({"T1033"}))]
    assert anchor_weights(metas, "T1033", rules) == ({1: 1}, "fallback")
    assert anchor_weights(metas, "T1055", rules) == ({}, "none")


# --- attack window --------------------------------------------------------------


def test_attack_window_picks_densest_cluster_and_sorts_by_time() -> None:
    # 1000 events, file order reversed; weak anchor at t=100, strong cluster at t=700..702
    metas = [meta(i, float(999 - i)) for i in range(1000)]
    weights = {i: 1 for i in range(1000) if 99 <= 999 - i <= 100}
    weights.update({i: 1 for i in range(1000) if 700 <= 999 - i <= 702})
    sl = pick_attack_slice(metas, weights, max_events=100)
    assert sl is not None
    assert len(sl.events) == 100
    assert [e.t for e in sl.events] == sorted(e.t for e in sl.events)
    assert sorted(e.t for e in sl.anchors) == [700.0, 701.0, 702.0]


def test_attack_window_prefers_higher_weight_over_count() -> None:
    metas = [meta(i, float(i)) for i in range(1000)]
    weights = {10: 1, 11: 1, 12: 1, 13: 1, 800: 3}
    sl = pick_attack_slice(metas, weights, max_events=50)
    assert sl is not None and [e.idx for e in sl.anchors] == [800]


def test_attack_window_small_host_is_taken_whole() -> None:
    metas = [meta(i, float(i)) for i in range(10)]
    sl = pick_attack_slice(metas, {4: 1})
    assert sl is not None and len(sl.events) == 10


def test_attack_window_respects_byte_cap() -> None:
    metas = [meta(i, float(i), size=10_000) for i in range(300)]
    sl = pick_attack_slice(metas, {150: 1}, max_events=250, max_bytes=450_000)
    assert sl is not None
    assert sum(e.size for e in sl.events) <= 450_000 and 150 in {e.idx for e in sl.anchors}


def test_attack_window_stays_on_one_host() -> None:
    metas = [meta(i, float(i), host="a" if i % 2 else "b") for i in range(400)]
    sl = pick_attack_slice(metas, {100: 1}, max_events=100)
    assert sl is not None and len({e.host for e in sl.events}) == 1


def test_no_anchors_no_slice() -> None:
    assert pick_attack_slice([meta(0, 0.0)], {}) is None


# --- background -----------------------------------------------------------------


def test_background_keeps_away_from_flagged_events() -> None:
    metas = [meta(i, float(i), eid=1 + i % 3, suspicious=(i == 500)) for i in range(1000)]
    (bg,) = pick_background_slices(metas, max_events=200, min_events=100, margin=20.0, min_span=10.0)
    assert all(abs(e.t - 500.0) >= 20.0 for e in bg.events)
    assert not any(e.flagged for e in bg.events)


def test_background_rejects_bursts_and_short_runs() -> None:
    burst = [meta(i, i * 0.001) for i in range(300)]  # 300 events in 0.3 s
    assert pick_background_slices(burst, min_events=100, min_span=10.0) == []
    short = [meta(i, float(i)) for i in range(60)]
    assert pick_background_slices(short, min_events=100, min_span=1.0) == []


def test_background_is_deterministic() -> None:
    metas = [meta(i, float(i), eid=1 + i % 4) for i in range(800)]
    assert pick_background_slices(metas) == pick_background_slices(metas)


# --- the committed slices (data/replay) ------------------------------------------

EXPECTED_ROUTES = {  # docs/PROJECT_PLAN.md section 8
    "T1003.001": "auto",
    "T1021.002": "human",
    "T1033": "dismiss",
    "T1053.005": "human",
    "T1055": "auto",
    "T1059": "auto",
}


@pytest.fixture(scope="module")
def manifest() -> dict:
    path = REPLAY / "manifest.yaml"
    if not path.exists():
        pytest.skip("data/replay not generated; run scripts/slice_logs.py")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def test_manifest_lists_all_six_scenarios(manifest: dict) -> None:
    assert {s["scenario"]: s["expected_route"] for s in manifest["scenarios"]} == EXPECTED_ROUTES
    for s in manifest["scenarios"]:
        assert isinstance(s["expected_actions"], list)
        assert s["anchor"] in {"sigma", "fallback"}


def test_slices_are_small_and_not_in_lfs(manifest: dict) -> None:
    files = [s["file"] for s in manifest["scenarios"]] + [b["file"] for b in manifest["background"]]
    assert len(files) >= 7
    for rel in files:
        assert (REPLAY / rel).stat().st_size < 600_000, rel
    attributes = ROOT / ".gitattributes"
    assert "data/replay" not in (attributes.read_text() if attributes.exists() else "")


def test_attack_slices_match_manifest(manifest: dict) -> None:
    for s in manifest["scenarios"]:
        events = list(normalize_file(REPLAY / s["file"], scenario=s["scenario"]))
        assert len(events) == s["events"]
        assert len({e.host for e in events}) == 1 and events[0].host == s["host"]
        times = [e.timestamp for e in events]
        assert times == sorted(times), s["file"]
        record_ids = {e.parsed["EventRecordID"] for e in events}
        assert s["attack_event_record_ids"] and set(s["attack_event_record_ids"]) <= record_ids
        assert s["attack_window"]["start"] <= s["attack_window"]["end"]


def test_background_slices_are_clean(manifest: dict) -> None:
    rules = load_sigma_rules(RULES_DIR)
    assert rules.loaded, "no Sigma rule loaded"
    for b in manifest["background"]:
        events = list(normalize_file(REPLAY / b["file"], scenario="background"))
        assert len(events) == b["events"] and len({e.host for e in events}) == 1
        times = [e.timestamp for e in events]
        assert times == sorted(times)
        for e in events:
            assert not is_suspicious(e.parsed), (b["file"], e.parsed.get("Image"))
            assert rules.match_event(e.parsed) == [], (b["file"], e.parsed.get("Image"))


def test_background_is_clean_under_all_fourteen_rules(manifest: dict) -> None:
    rules = load_sigma_rules(RULES_DIR)
    assert len(rules.loaded) == 14 and rules.failed == []
    assert manifest["sigma"]["rules_failed_to_load"] == [] and len(manifest["sigma"]["rules_loaded"]) == 14


def test_anchors_come_from_real_sigma_wherever_a_rule_fires(manifest: dict) -> None:
    """`anchor: sigma` iff one of the scenario's own rules (t<NNNN>_*.yml) fires on its slice; fallback only where none does."""
    rules = load_sigma_rules(RULES_DIR)
    for s in manifest["scenarios"]:
        prefix = f"t{s['scenario'].split('.')[0][1:]}_"
        fired = {h.rule_file for e in normalize_file(REPLAY / s["file"]) for h in rules.match_event(e.parsed) if h.rule_file.startswith(prefix)}
        if s["anchor"] == "sigma":
            assert fired and set(s["sigma_rules"]) <= fired, s["scenario"]
        else:
            assert s["anchor"] == "fallback" and fired == set() and s["sigma_rules"] == [], s["scenario"]
    anchors = {s["scenario"]: s["anchor"] for s in manifest["scenarios"]}
    assert anchors == {"T1003.001": "sigma", "T1033": "sigma", "T1053.005": "sigma", "T1021.002": "fallback", "T1055": "fallback", "T1059": "fallback"}
