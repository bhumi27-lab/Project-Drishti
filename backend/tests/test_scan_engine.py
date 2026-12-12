"""SigmaScanEngine as pytest (was backend/app/scan_service/test_scan_engine.py, a print-only script).

The engine's own batch scan (run_targeted_scan) and its per-event match_event, on the
small replay slices in data/replay/ (normal git, no LFS needed): every attack slice
triggers exactly its expected Sigma rules, every background slice triggers none.
One extra test runs Vedang's original scenario on the full T1003.001 recording when
that file has been pulled from Git LFS.
"""

import shutil
from collections import Counter
from pathlib import Path

import pytest
import yaml

from app.ingest.normalize import normalize_file
from app.scan_service.scan_engine import SigmaScanEngine
from app.services.event_pipeline import REPLAY_DIR, SIGMA_RULES_DIR

LOGS_DIR = SIGMA_RULES_DIR.parent / "Logs"
MANIFEST = yaml.safe_load((REPLAY_DIR / "manifest.yaml").read_text(encoding="utf-8"))
SCENARIOS = {s["scenario"]: s for s in MANIFEST["scenarios"]}

# Sigma hits per rule on each attack slice (real Sigma only; the stand-in checks are tested in test_watcher.py).
# The extras are real: the Atomic Red Team harness runs whoami and touches LSASS around the other tests.
EXPECTED_HITS: dict[str, dict[str, int]] = {
    "T1003.001": {"t1003_lsass_memdump.yml": 6, "t1003_lsass_comsvcs.yml": 2},
    "T1021.002": {},  # the PsExec rules need PSEXESVC.exe, which this recording does not contain
    "T1033": {"t1033_whoami.yml": 2},
    "T1053.005": {"t1053_schtasks.yml": 4, "t1033_whoami.yml": 1},
    "T1055": {"t1003_lsass_memdump.yml": 1},  # no T1055 rule fires: anchored by the fallback check
    "T1059": {},  # /EncodedCommand, /E and VwBy... base64 are not covered by our two T1059 rules
}


@pytest.fixture(scope="module")
def engine() -> SigmaScanEngine:
    """One engine for the module: rules compile once, as in the app."""
    e = SigmaScanEngine(SIGMA_RULES_DIR, LOGS_DIR)
    e.load_rules()
    return e


def as_log(tmp_path: Path, slice_rel: str, name: str) -> Path:
    """run_targeted_scan looks for <name>*.log in its logs dir: give it a copy of the slice."""
    dst = tmp_path / f"{name}.log"
    shutil.copy(REPLAY_DIR / slice_rel, dst)
    return tmp_path


def hits_per_rule(engine: SigmaScanEngine, slice_rel: str) -> Counter[str]:
    return Counter(h.rule_file for e in normalize_file(REPLAY_DIR / slice_rel) for h in engine.match_event(e.parsed))


# --- Vedang's scenario: a targeted scan for t1003 -------------------------------------------


def test_targeted_scan_for_t1003_on_the_attack_slice(tmp_path: Path) -> None:
    result = SigmaScanEngine(SIGMA_RULES_DIR, as_log(tmp_path, "attacks/T1003.001.xml", "T1003.001")).run_targeted_scan("t1003")

    assert result["status"] == "success" and result["target_tested"] == "t1003"
    assert result["total_rules_compiled"] == 14
    assert result["total_events_parsed"] == SCENARIOS["T1003.001"]["events"] == 225
    assert result["raw_matches"] == 8 and result["total_unique_rules"] == 2

    rules = {r["rule_title"]: r for r in result["rules_triggered"]}
    assert set(rules) == {"Potential Credential Dumping Activity Via LSASS", "Lsass Memory Dump via Comsvcs DLL"}
    assert rules["Lsass Memory Dump via Comsvcs DLL"]["severity"] == "high"
    assert sum(i["occurrence_count"] for r in rules.values() for i in r["incidents"]) == result["raw_matches"]
    assert result["total_incidents"] == sum(len(r["incidents"]) for r in rules.values())

    (campaign,) = result["campaigns"]  # one host, one case
    assert campaign["target_host"] == "win-dc-807.attackrange.local" and campaign["case_id"] == "CASE-WIN-DC-807"
    assert campaign["max_severity"] == "high"
    assert campaign["attack_techniques"] == ["T1003.001"] and "credential-access" in campaign["attack_tactics"]
    assert campaign["total_incidents"] == result["total_incidents"]
    window = campaign["campaign_window"]
    assert window["first_seen"] <= window["last_seen"] and window["first_seen"].startswith("2020-11-03T15:52")


def test_targeted_scan_reports_a_missing_log(tmp_path: Path) -> None:
    result = SigmaScanEngine(SIGMA_RULES_DIR, tmp_path).run_targeted_scan("t9999")
    assert result["status"] == "error" and "t9999" in result["message"]
    assert result["raw_matches"] == 0 and result["rules_triggered"] == [] and result["campaigns"] == []


@pytest.mark.skipif(
    not (LOGS_DIR / "T1003.001.log").is_file() or (LOGS_DIR / "T1003.001.log").stat().st_size < 1000,
    reason="full recording not pulled from Git LFS",
)
def test_targeted_scan_on_the_full_t1003_recording() -> None:
    """Vedang's original test, on backend/app/scan_service/Logs/T1003.001.log (read only)."""
    result = SigmaScanEngine(SIGMA_RULES_DIR, LOGS_DIR).run_targeted_scan("T1003.001")
    assert result["status"] == "success" and result["total_events_parsed"] == 7960
    counts = {r["rule_title"]: sum(i["occurrence_count"] for i in r["incidents"]) for r in result["rules_triggered"]}
    assert counts == {
        "Potential Credential Dumping Activity Via LSASS": 54,
        "Lsass Memory Dump via Comsvcs DLL": 2,
        "Whoami Utility Execution": 8,
        "Suspicious Encoded PowerShell Command Line": 1,
    }
    assert result["raw_matches"] == 65


# --- every slice ----------------------------------------------------------------------------------


@pytest.mark.parametrize("scenario", sorted(EXPECTED_HITS))
def test_each_attack_slice_triggers_its_expected_rules(engine: SigmaScanEngine, scenario: str) -> None:
    s = SCENARIOS[scenario]
    assert dict(hits_per_rule(engine, s["file"])) == EXPECTED_HITS[scenario]
    assert set(s["sigma_rules"]) <= set(EXPECTED_HITS[scenario])  # what the manifest says anchored the slice really fires


def test_every_scenario_in_the_manifest_has_an_expectation() -> None:
    assert set(SCENARIOS) == set(EXPECTED_HITS)


@pytest.mark.parametrize("slice_rel", sorted(b["file"] for b in MANIFEST["background"]))
def test_each_background_slice_triggers_nothing(engine: SigmaScanEngine, slice_rel: str) -> None:
    assert hits_per_rule(engine, slice_rel) == Counter()


@pytest.mark.parametrize("scenario", sorted(EXPECTED_HITS))
def test_batch_scan_and_event_by_event_agree_on_every_attack_slice(tmp_path: Path, engine: SigmaScanEngine, scenario: str) -> None:
    result = SigmaScanEngine(SIGMA_RULES_DIR, as_log(tmp_path, SCENARIOS[scenario]["file"], scenario)).run_targeted_scan(scenario)
    assert result["status"] == "success"
    assert result["raw_matches"] == sum(EXPECTED_HITS[scenario].values())
    assert engine.match_errors == Counter()  # no rule raised on any slice event
