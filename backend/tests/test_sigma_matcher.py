"""The Sigma matcher that replaced sigma-rule-matcher: every rule loads, and each Sigma feature our rules use behaves per the spec."""

import logging
import textwrap
from pathlib import Path

import pytest
from sigma.rule import SigmaRule

from app.ingest.slicing import load_sigma_rules
from app.scan_service.scan_engine import SigmaScanEngine
from app.scan_service.sigma_matcher import CompiledRule, UnsupportedSigmaFeature, compile_rule
from app.services.event_pipeline import SIGMA_RULES_DIR

ALL_RULES = sorted(p.name for p in SIGMA_RULES_DIR.glob("*.yml"))


def rule(detection: str, category: str | None = "process_creation") -> CompiledRule:
    logsource = f"logsource:\n    product: windows\n    category: {category}\n" if category else "logsource:\n    product: other\n"
    text = f"title: t\nid: 6f1ed8a5-0bcd-4d6c-9e51-2cbe1a5f6d10\nstatus: test\n{logsource}detection:\n{textwrap.indent(textwrap.dedent(detection), '    ')}"
    return compile_rule(SigmaRule.from_yaml(text))


def ev(**fields: str) -> dict[str, str]:
    return {"EventID": "1", **fields}


# --- all 14 rules -----------------------------------------------------------------------


def test_all_fourteen_rules_load() -> None:
    rules = load_sigma_rules(SIGMA_RULES_DIR)
    assert len(ALL_RULES) == 14
    assert rules.loaded == ALL_RULES and rules.failed == [] and rules.errors == {}


@pytest.mark.parametrize("name", ["t1033_whoami.yml", "t1033_whoami_system.yml", "t1053_schtasks_encoded.yml", "t1053_schtasks_xml.yml", "t1055_uncommon_source.yml", "t1059_powershell_encoded.yml", "t1059_powershell_patterns.yml"])
def test_the_seven_rules_that_used_to_fail_now_compile(name: str) -> None:
    compiled = compile_rule(SigmaRule.from_yaml((SIGMA_RULES_DIR / name).read_text(encoding="utf-8")))
    assert compiled.match({"EventID": "1"}) in (True, False)  # evaluates without raising


def test_whoami_rule_list_of_maps_matches_either_branch() -> None:
    whoami = compile_rule(SigmaRule.from_yaml((SIGMA_RULES_DIR / "t1033_whoami.yml").read_text(encoding="utf-8")))
    assert whoami.match(ev(Image=r"C:\Windows\System32\WHOAMI.EXE"))  # branch 1, case-insensitive
    assert whoami.match(ev(Image=r"C:\x\renamed.exe", OriginalFileName="whoami.exe"))  # branch 2
    assert not whoami.match(ev(Image=r"C:\Windows\System32\cmd.exe", OriginalFileName="Cmd.Exe"))
    assert not whoami.match({"EventID": "5", "Image": r"C:\Windows\System32\whoami.exe"})  # process ended, not created


# --- Sigma features -------------------------------------------------------------------


def test_modifiers_contains_startswith_endswith_and_all() -> None:
    r = rule(
        """
        selection:
            CommandLine|contains|all: ['-enc', 'hidden']
            Image|endswith: '\\powershell.exe'
            ParentImage|startswith: 'C:\\Windows\\'
        condition: selection
        """
    )
    base = dict(Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", ParentImage=r"C:\Windows\explorer.exe")
    assert r.match(ev(CommandLine="powershell -W Hidden -Enc AAAA", **base))
    assert not r.match(ev(CommandLine="powershell -Enc AAAA", **base))  # |all: both needed
    assert not r.match(ev(CommandLine="x -enc hidden", **{**base, "ParentImage": r"D:\Windows\explorer.exe"}))


def test_plain_value_is_an_exact_case_insensitive_match_with_wildcards() -> None:
    r = rule("selection:\n    Image: 'C:\\Tools\\p?exec*.exe'\ncondition: selection")
    assert r.match(ev(Image=r"c:\tools\PSEXEC64.exe"))
    assert not r.match(ev(Image=r"C:\Tools\psexec.exe.bak"))
    assert not r.match(ev(Image=r"X:C:\Tools\psexec.exe"))  # anchored at both ends


def test_regex_metacharacters_in_values_are_literal() -> None:
    r = rule("selection:\n    CommandLine|contains: 'a.b(c)+'\ncondition: selection")
    assert r.match(ev(CommandLine="x a.b(c)+ y")) and not r.match(ev(CommandLine="x aXb(c)c y"))


def test_null_matches_missing_or_empty_and_empty_string_matches_only_empty() -> None:
    null = rule("filter:\n    TargetImage: null\ncondition: filter")
    assert null.match(ev()) and null.match(ev(TargetImage="")) and not null.match(ev(TargetImage="x"))
    empty = rule("filter:\n    TargetImage: ''\ncondition: filter")
    assert empty.match(ev(TargetImage="")) and not empty.match(ev()) and not empty.match(ev(TargetImage="x"))


def test_numbers_compare_as_numbers() -> None:
    r = rule("selection:\n    TargetParentProcessId: 4\ncondition: selection")
    assert r.match(ev(TargetParentProcessId="4")) and not r.match(ev(TargetParentProcessId="40"))
    assert not r.match(ev(TargetParentProcessId="four")) and not r.match(ev())


def test_a_missing_field_never_matches_a_value_but_not_of_it_does() -> None:
    r = rule("selection:\n    Image|endswith: '.exe'\nfilter:\n    User|contains: 'SYSTEM'\ncondition: selection and not filter")
    assert r.match(ev(Image="a.exe"))  # no User field: the filter does not apply
    assert not r.match(ev(Image="a.exe", User="NT AUTHORITY\\SYSTEM"))
    assert not r.match(ev())


def test_one_of_and_all_of_selectors_and_brackets() -> None:
    r = rule(
        """
        selection_img:
            Image|endswith: '\\schtasks.exe'
        selection_cli_create:
            CommandLine|contains: '/create'
        selection_cli_xml:
            CommandLine|contains: '/xml'
        selection_standalone:
            CommandLine|contains: 'register'
        filter_optional_a:
            User: 'svc'
        filter_optional_b:
            User: 'backup'
        condition: selection_img and (all of selection_cli_* or selection_standalone) and not 1 of filter_optional_*
        """
    )
    img = r"C:\Windows\System32\schtasks.exe"
    assert r.match(ev(Image=img, CommandLine="schtasks /create /xml t.xml"))
    assert r.match(ev(Image=img, CommandLine="register-it"))
    assert not r.match(ev(Image=img, CommandLine="schtasks /create /tn x"))  # all of selection_cli_*: needs /xml too
    assert not r.match(ev(Image=img, CommandLine="register", User="backup"))  # 1 of filter_optional_*


def test_keywords_search_every_field() -> None:
    r = rule("keywords:\n    - 'mimikatz'\ncondition: keywords")
    assert r.match(ev(CommandLine="run Mimikatz.exe")) and r.match(ev(Image=r"C:\mimikatz\a.exe"))
    assert not r.match(ev(Image="clean.exe"))


def test_logsource_category_limits_the_event_ids() -> None:
    access = rule("selection:\n    TargetImage|endswith: '\\lsass.exe'\ncondition: selection", category="process_access")
    assert access.event_ids == frozenset({"10"})
    assert access.match({"EventID": "10", "TargetImage": r"C:\Windows\System32\lsass.exe"})
    assert not access.match({"EventID": "1", "TargetImage": r"C:\Windows\System32\lsass.exe"})
    assert rule("selection:\n    A: b\ncondition: selection", category=None).event_ids is None  # not Sysmon: fields only


def test_unsupported_features_fail_at_compile_time_not_at_match_time() -> None:
    with pytest.raises(UnsupportedSigmaFeature, match="logsource category"):
        rule("selection:\n    A: b\ncondition: selection", category="made_up_category")


# --- errors are logged, not swallowed ------------------------------------------------------


def test_a_broken_rule_is_logged_and_reported(tmp_path: Path, caplog) -> None:
    (tmp_path / "good.yml").write_text((SIGMA_RULES_DIR / "t1033_whoami.yml").read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "broken.yml").write_text("title: x\ndetection:\n    condition: nothing_here\n", encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        rules = load_sigma_rules(tmp_path)
    assert rules.loaded == ["good.yml"] and rules.failed == ["broken.yml"]
    assert "broken.yml" in rules.errors and rules.errors["broken.yml"]
    assert any("broken.yml" in r.getMessage() for r in caplog.records)


def test_a_rule_that_raises_while_matching_is_counted_and_logged_once(tmp_path: Path, caplog) -> None:
    engine = SigmaScanEngine(SIGMA_RULES_DIR, tmp_path)
    (tmp_path / "x.log").write_text("<Event><System><EventID>1</EventID><Computer>h</Computer></System><EventData><Data Name='Image'>a</Data></EventData></Event>" * 3)

    class Boom:
        def match(self, _event):
            raise RuntimeError("boom")

    engine.load_rules = lambda: engine.matchers.append({"filename": "boom.yml", "title": "b", "id": "b", "level": "low", "attack_tactics": [], "attack_techniques": [], "attack_software": [], "matcher": Boom()})  # type: ignore[method-assign]
    with caplog.at_level(logging.WARNING):
        result = engine.run_targeted_scan("x")
    assert result["status"] == "success" and engine.match_errors["boom.yml"] == 3
    assert sum("boom.yml" in r.getMessage() for r in caplog.records) == 1
