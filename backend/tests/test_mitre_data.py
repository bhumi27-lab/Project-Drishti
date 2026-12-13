"""MITRE ATT&CK STIX bundle -> live techniques (parse rules on a tiny bundle; the real download if present)."""

import pytest
import yaml

from app.rag.mitre_data import TECHNIQUES_PATH, VERSION_PATH, load_techniques, parse_bundle, save_techniques, stix_url


def pattern(tid: str, name: str, *phases: str, stix: str | None = None, **extra) -> dict:
    return {
        "type": "attack-pattern",
        "id": stix or f"attack-pattern--{tid}",
        "name": name,
        "description": f"{name} description (Citation: Someone)",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases],
        "x_mitre_platforms": ["Windows"],
        "x_mitre_is_subtechnique": "." in tid,
        "external_references": [
            {"source_name": "mitre-attack", "external_id": tid, "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}"},
            {"source_name": "capec", "external_id": "CAPEC-1"},
        ],
        "modified": "2026-01-01T00:00:00.000Z",
        **extra,
    }


def tactic(short: str, name: str) -> dict:
    return {"type": "x-mitre-tactic", "id": f"x-mitre-tactic--{short}", "name": name, "x_mitre_shortname": short}


BUNDLE = {
    "type": "bundle",
    "spec_version": "2.1",
    "objects": [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "name": "Enterprise ATT&CK", "x_mitre_version": "99.1",
         "modified": "2026-11-05T00:00:00.000Z"},
        tactic("execution", "Execution"),
        tactic("persistence", "Persistence"),
        tactic("credential-access", "Credential Access"),
        {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1",
         "tactic_refs": ["x-mitre-tactic--execution", "x-mitre-tactic--persistence", "x-mitre-tactic--credential-access"]},
        pattern("T1003", "OS Credential Dumping", "credential-access"),
        pattern("T1003.001", "LSASS Memory", "credential-access"),
        pattern("T1053", "Scheduled Task/Job", "persistence", "execution"),  # listed out of matrix order
        pattern("T1053.005", "Scheduled Task", "persistence", "execution", "persistence"),
        pattern("T1000", "Old and revoked", "execution", revoked=True),
        pattern("T1001", "Old and deprecated", "execution", x_mitre_deprecated=True),
        pattern("T1002.001", "Orphan sub-technique", "execution"),  # its parent T1002 is not in the bundle
        {**pattern("T1004", "Not mitre-attack"), "external_references": [{"source_name": "capec", "external_id": "CAPEC-2"}]},
        {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT-something"},
    ],
}


def test_keeps_live_techniques_and_sub_techniques_only() -> None:
    release = parse_bundle(BUNDLE)
    assert release.attack_version == "99.1" and release.spec_version == "2.1"
    assert [t.id for t in release.techniques] == ["T1003", "T1003.001", "T1053", "T1053.005"]


def test_sub_techniques_carry_their_parent() -> None:
    by = {t.id: t for t in parse_bundle(BUNDLE).techniques}
    lsass = by["T1003.001"]
    assert lsass.is_subtechnique and lsass.parent_id == "T1003"
    assert lsass.name == "LSASS Memory" and lsass.full_name == "OS Credential Dumping: LSASS Memory"
    assert by["T1003"].full_name == "OS Credential Dumping" and by["T1003"].parent_id is None
    assert lsass.url == "https://attack.mitre.org/techniques/T1003/001" and lsass.platforms == ["Windows"]
    assert "(Citation: Someone)" in lsass.description  # kept as published; cleaned at ingest


def test_tactics_follow_the_matrix_order_without_duplicates() -> None:
    task = {t.id: t for t in parse_bundle(BUNDLE).techniques}["T1053.005"]
    assert task.tactics == ["execution", "persistence"]
    assert task.tactic_names == ["Execution", "Persistence"]


def test_a_bundle_without_a_version_is_refused() -> None:
    with pytest.raises(ValueError, match="x_mitre_version"):
        parse_bundle({"objects": [pattern("T1003", "x", "credential-access")]})


def test_round_trip_and_urls(tmp_path) -> None:
    path = tmp_path / "techniques.json"
    release = parse_bundle(BUNDLE)
    save_techniques(release, path)
    assert load_techniques(path) == release
    with pytest.raises(FileNotFoundError, match="download_mitre.py"):
        load_techniques(tmp_path / "missing.json")
    assert stix_url().endswith("/enterprise-attack/enterprise-attack.json")
    assert stix_url("18.1").endswith("/enterprise-attack/enterprise-attack-18.1.json")


# --- the real download (data/mitre is git-ignored, so this skips on a fresh clone) ---------------


@pytest.mark.skipif(not TECHNIQUES_PATH.exists(), reason="run scripts/download_mitre.py")
def test_the_downloaded_release() -> None:
    release = load_techniques()
    info = yaml.safe_load(VERSION_PATH.read_text(encoding="utf-8"))
    assert info["attack_version"] == release.attack_version
    assert info["kept"]["total"] == len(release.techniques) > 500
    by = {t.id: t for t in release.techniques}
    for tid in ("T1003.001", "T1021.002", "T1033", "T1053.005", "T1055", "T1059", "T1059.001"):  # our scenarios
        assert tid in by and by[tid].description and by[tid].tactics
    assert len(by) == len(release.techniques)  # ids are unique
