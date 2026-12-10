"""SigmaScanEngine.match_event: rules load once, every user matches one event at a time, batch scans give the same answers."""

import shutil
from pathlib import Path

import pytest

import app.scan_service.scan_engine as scan_engine_module
from app.agents.watcher import WatcherLite, primary_technique
from app.ingest.normalize import normalize_file
from app.ingest.slicing import load_sigma_rules
from app.scan_service.scan_engine import RuleHit, SigmaScanEngine
from app.services.event_pipeline import REPLAY_DIR, SIGMA_RULES_DIR

LSASS_SLICE = REPLAY_DIR / "attacks" / "T1003.001.xml"


@pytest.fixture
def engine(tmp_path: Path) -> SigmaScanEngine:
    shutil.copy(LSASS_SLICE, tmp_path / "T1003.001.log")  # run_targeted_scan looks for *.log
    return SigmaScanEngine(SIGMA_RULES_DIR, tmp_path)


def test_match_event_returns_rule_hits_with_their_metadata(engine) -> None:
    hits = [h for e in normalize_file(LSASS_SLICE) for h in engine.match_event(e.parsed)]
    assert {h.rule_file for h in hits} == {"t1003_lsass_memdump.yml", "t1003_lsass_comsvcs.yml"}
    comsvcs = next(h for h in hits if h.rule_file == "t1003_lsass_comsvcs.yml")
    assert isinstance(comsvcs, RuleHit)
    assert comsvcs.level == "high" and comsvcs.techniques == ("T1003.001",) and "credential-access" in comsvcs.tactics
    assert comsvcs.title and comsvcs.rule_id != "N/A"


def test_a_quiet_event_has_no_hits(engine) -> None:
    assert engine.match_event({"EventID": "1", "Image": r"C:\Windows\System32\notepad.exe"}) == []


def test_rules_are_compiled_once_however_often_they_are_used(engine, monkeypatch) -> None:
    calls = 0
    real = scan_engine_module.compile_rule

    def counting(rule):
        nonlocal calls
        calls += 1
        return real(rule)

    monkeypatch.setattr(scan_engine_module, "compile_rule", counting)
    for e in list(normalize_file(LSASS_SLICE))[:50]:
        engine.match_event(e.parsed)
    engine.run_targeted_scan("t1003")
    engine.load_rules()
    assert calls == 14 and len(engine.matchers) == 14
    engine.load_rules(force=True)  # an explicit reload is still possible
    assert calls == 28 and len(engine.matchers) == 14


def test_a_second_batch_scan_gives_the_same_answer(engine) -> None:
    # Before: run_targeted_scan reloaded (appended) the rules on every call, so the second scan counted every hit twice.
    first, second = engine.run_targeted_scan("t1003"), engine.run_targeted_scan("t1003")
    assert first["total_rules_compiled"] == second["total_rules_compiled"] == 14
    assert first["raw_matches"] == second["raw_matches"] == 8


def test_batch_scan_agrees_with_event_by_event(engine) -> None:
    result = engine.run_targeted_scan("t1003")
    per_event = sum(len(engine.match_event(e)) for e in engine.parse_sysmon_xml(engine.logs_dir / "T1003.001.log"))
    assert result["status"] == "success" and result["raw_matches"] == per_event
    assert {r["rule_title"] for r in result["rules_triggered"]} == {"Potential Credential Dumping Activity Via LSASS", "Lsass Memory Dump via Comsvcs DLL"}


def test_the_watcher_and_the_slicer_share_one_loaded_engine() -> None:
    rules = load_sigma_rules(SIGMA_RULES_DIR)
    assert rules.engine is not None and len(rules.engine.matchers) == 14
    watcher = WatcherLite(None, None, rules)  # type: ignore[arg-type]
    detections = [d for e in normalize_file(LSASS_SLICE) for d in watcher.detect(e)]
    assert {d.rule_file for d in detections} == {"t1003_lsass_memdump.yml", "t1003_lsass_comsvcs.yml"}
    assert len(rules.engine.matchers) == 14 and watcher.match_errors == 0


def test_technique_order_follows_the_rule_and_is_stable() -> None:
    rules = load_sigma_rules(SIGMA_RULES_DIR)
    assert rules.meta["t1053_schtasks_xml.yml"].techniques == ["T1036.005", "T1053.005"]  # as written in the YAML
    assert rules.meta["t1053_schtasks_encoded.yml"].techniques == ["T1053.005", "T1059.001"]
    assert rules.meta["t1059_powershell_obfuscated.yml"].techniques == []  # the rule has no technique tag


@pytest.mark.parametrize(
    ("rule_file", "techniques", "expected"),
    [
        ("t1053_schtasks_xml.yml", ("T1036.005", "T1053.005"), "T1053.005"),  # the one the file is named after
        ("t1053_schtasks_encoded.yml", ("T1053.005", "T1059.001"), "T1053.005"),
        ("t1021_psexec_client.yml", ("T1569.002",), "T1569.002"),  # no name match: first tag
        ("t1059_powershell_obfuscated.yml", (), None),
    ],
)
def test_primary_technique(rule_file: str, techniques: tuple[str, ...], expected: str | None) -> None:
    assert primary_technique(rule_file, techniques) == expected
