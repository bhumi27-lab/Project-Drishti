"""Phase 8 evaluation helpers: answer masking, the leak check, the locked labels and the metrics. No database, no network."""

import base64
import json
import sys

import pytest

from tests.conftest import ROOT

sys.path.insert(0, str(ROOT / "evaluation"))

import calibrate  # noqa: E402
import labelling  # noqa: E402
import masking  # noqa: E402
import metrics  # noqa: E402

PROCDUMP = r"C:\AtomicRedTeam\atomics\T1003.001\bin\procdump.exe -accepteula -ma lsass.exe C:\Windows\Temp\lsass_dump.dmp"


def encoded(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode()


def test_the_tool_and_technique_ids_go_but_the_evidence_stays() -> None:
    assert masking.mask_text(PROCDUMP) == r"C:\project\project\project\bin\procdump.exe -accepteula -ma lsass.exe C:\Windows\Temp\lsass_dump.dmp"
    assert masking.mask_text('schtasks /tn "T1053_005_OnLogon" /rp At0micStrong /tn "Atomic task"') == \
        'schtasks /tn "project_OnLogon" /rp projectStrong /tn "project task"'


def test_encoded_powershell_is_masked_inside_and_stays_valid() -> None:
    launcher = encoded('Import-Module Invoke-AtomicRedTeam.psd1; Invoke-AtomicTest "T1033"')
    cmd = f"powershell.exe -encodedcommand {launcher}"
    out = masking.mask_text(cmd)
    assert masking.decoded_parts(out) == ['Import-Module Invoke-project.psd1; Invoke-project "project"']
    harmless = f"powershell.exe -e {encoded('Write-Host 5806def2-7e51-421a-aeb2-3d08f7f06967')}"
    assert masking.mask_text(harmless) == harmless  # nothing to hide: left byte for byte


def test_the_leak_check_finds_plain_and_encoded_answers_but_not_the_sigma_hint() -> None:
    data = {"alert": {"rule_title": "x"}, "sigma_hint": {"techniques": ["T1003.001"]}, "mitre_matches": [{"technique_id": "T1003.001"}],
            "events": [{"command_line": f"powershell -e {encoded('Invoke-AtomicTest T1033')}"}]}
    message = f"intro\n<<<DATA ab12>>>\n{json.dumps(data)}\n<<<END DATA ab12>>>\nend"
    assert masking.prompt_leaks(message) == ["encoded: Atomic", "encoded: T1033"]
    data["events"] = masking.mask(data["events"])
    clean = f"<<<DATA ab12>>>\n{json.dumps(data)}\n<<<END DATA ab12>>>"
    assert masking.prompt_leaks(clean) == []


def test_the_labels_are_locked_and_unchanged() -> None:
    labelling.check_lock()
    counts = {label: 0 for label in labelling.LABELS}
    for row in labelling.read_events():
        counts[row["label"]] += 1
    assert counts == {"attack": 166, "background": 2536, "uncertain": 103}


def test_uncertain_events_are_left_out_unless_a_what_if_says_otherwise() -> None:
    labels = {("s", "1"): "attack", ("s", "2"): "background", ("s", "3"): "uncertain", ("s", "4"): "attack"}
    flagged = {("s", "1"), ("s", "3")}
    assert metrics.confusion(flagged, labels) == metrics.Confusion(tp=1, fp=0, fn=1, tn=1)
    assert metrics.confusion(flagged, labels, "attack") == metrics.Confusion(tp=2, fp=0, fn=1, tn=1)
    assert metrics.confusion(flagged, labels, "background") == metrics.Confusion(tp=1, fp=1, fn=1, tn=1)
    assert str(metrics.confusion(flagged, labels).recall) == "50% (1/2)"


@pytest.mark.parametrize(("got", "strict", "accepted", "family"), [
    ("T1021.002", True, True, True), ("T1569.002", False, True, False), ("T1021", False, False, True), (None, False, False, False)])
def test_technique_scoring(got, strict, accepted, family) -> None:
    exp = {"technique": "T1021.002", "accept": ["T1569.002"]}
    assert metrics.technique_score(got, exp) == {"strict": strict, "accepted": accepted, "family": family}


def test_the_search_alone_is_matched_to_its_alert() -> None:
    run = {"semantic_only": [[{"technique_id": t} for t in ("T1", "T2", "T3", "T4")], [{"technique_id": t} for t in ("T5", "T6", "T7")]]}
    incident = {"mitre_matches": [{"technique_id": "T9", "source": "hint"}, {"technique_id": "T6", "source": "semantic"},
                                  {"technique_id": "T5", "source": "both"}, {"technique_id": "T7", "source": "semantic"}]}
    assert metrics.semantic_alone(run, incident) == ["T5", "T6", "T7"]
    assert metrics.hit_at(["T5", "T6", "T7"], {"technique": "T6"}, 1, "strict") is False
    assert metrics.hit_at(["T5", "T6", "T7"], {"technique": "T6"}, 3, "strict") is True


def test_attack_time_counts_from_when_an_attack_event_is_in_an_alert() -> None:
    # The alert opens on an uncertain event at 10 s; the slice's first attack event arrives at 11 s and joins it.
    at = lambda s: f"2026-12-19T10:00:{s:02d}+00:00"  # noqa: E731
    labels = {("attacks/X.xml", "1"): "uncertain", ("attacks/X.xml", "2"): "attack"}
    incident = {"key": "h|T1", "records": ["1", "2"], "record_times": {"1": at(10), "2": at(11)}, "alert_at": at(10),
                "stages": [{"to": "human", "at": at(20)}], "actions": []}
    row = metrics.per_alert(incident, None, labels, "attacks/X.xml", {"1": at(10), "2": at(11)})
    assert row["seconds_first_attack_to_alert"] == 0  # never negative: the alert held no attack event before 11 s
    assert row["seconds_to_alert"] == 0 and row["seconds_to_decision"] == 10 and row["seconds_to_action"] is None


def test_rescoring_with_the_gates_own_code_reproduces_every_saved_run() -> None:
    runs = calibrate.load_runs(ROOT / "evaluation" / "results")
    threshold, _ = calibrate.baseline()
    assert len(runs) == 30
    assert all(calibrate.rescore(r, threshold) == (r.saved_confidence, r.saved_decision) for r in runs)


def test_a_fitted_threshold_moves_only_when_it_routes_more_runs_right() -> None:
    # (score, every guard passed, expected route)
    tie = [(0.85, True, "auto"), (0.60, True, "human")]
    assert calibrate.pick_threshold(tie, 0.80) == (0.80, 2)  # 0.80 already routes both right: keep it
    lower = [(0.70, True, "auto"), (0.60, True, "human")]
    assert calibrate.pick_threshold(lower, 0.80) == (0.65, 2)  # the middle of 0.601-0.700
    blocked = [(0.95, False, "human")]  # a guard sends it to a person whatever the threshold
    assert calibrate.pick_threshold(blocked, 0.80) == (0.80, 1)


def test_learned_weights_are_the_regression_in_gate_terms() -> None:
    from dataclasses import replace

    base = calibrate.Run("a", "s", 1, "default", {}, True, 0.0, "human", "human")
    runs = [replace(base, values={"anomaly": a, "mitre": mi, "llm": ll}, expected="auto" if a + mi + ll > 1.9 else "human")
            for a, mi, ll in ((0.9, 0.7, 0.95), (0.85, 0.6, 0.9), (0.8, 0.65, 0.9), (0.6, 0.5, 0.6), (0.55, 0.45, 0.7), (0.5, 0.5, 0.5))]
    fit = calibrate.learn(runs)
    assert fit["all_positive"] and abs(sum(fit["weights"].values()) - 1) < 1e-3
    model, scaler = fit["_model"]
    for r in runs:  # weights . signals >= threshold  <=>  probability >= 0.5
        x = [r.values[n] for n in calibrate.SIGNALS3]
        by_gate = sum(fit["weights"][n] * v for n, v in zip(calibrate.SIGNALS3, x)) >= fit["threshold"]
        assert by_gate == (model.predict_proba(scaler.transform([x]))[0, 1] >= 0.5)
