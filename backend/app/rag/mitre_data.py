"""MITRE ATT&CK Enterprise (STIX 2.1 bundle) -> the techniques the Detective can cite.

Keeps techniques and sub-techniques (``attack-pattern`` objects with a ``mitre-attack``
external id) that are neither revoked nor deprecated. Used by ``scripts/download_mitre.py``
(writes ``data/mitre/techniques.json``) and by the ChromaDB ingest.
"""

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from app.core.config import PROJECT_ROOT

MITRE_DIR = PROJECT_ROOT / "data" / "mitre"
BUNDLE_PATH = MITRE_DIR / "enterprise-attack.json"  # the raw download (git-ignored, ~45 MB)
TECHNIQUES_PATH = MITRE_DIR / "techniques.json"  # the filtered list (git-ignored)
VERSION_PATH = MITRE_DIR / "attack_version.yaml"  # which ATT&CK release, from where (kept in git)

STIX_BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack"
_TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


class Technique(BaseModel):
    id: str  # T1003 or T1003.001
    name: str  # "LSASS Memory"
    full_name: str  # "OS Credential Dumping: LSASS Memory" (sub-techniques get the parent's name in front)
    is_subtechnique: bool
    parent_id: str | None
    tactics: list[str]  # ATT&CK short names, in matrix order: "credential-access"
    tactic_names: list[str]  # "Credential Access"
    platforms: list[str]
    description: str  # as published (Markdown, with "(Citation: ...)" markers)
    url: str | None
    stix_id: str
    modified: str | None


class Release(BaseModel):
    attack_version: str  # x_mitre_version of the collection, e.g. "18.1"
    spec_version: str | None
    modified: str | None
    techniques: list[Technique]


def stix_url(version: str | None = None) -> str:
    """The latest Enterprise bundle, or a pinned release (``enterprise-attack-18.1.json``)."""
    return f"{STIX_BASE}/enterprise-attack-{version}.json" if version else f"{STIX_BASE}/enterprise-attack.json"


def _attack_id(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and _TECHNIQUE_ID.match(ref.get("external_id", "")):
            return ref["external_id"], ref.get("url")
    return None, None


def _is_live(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def parse_bundle(bundle: dict[str, Any]) -> Release:
    """Techniques and sub-techniques, sorted by id; revoked and deprecated ones are dropped."""
    objects: Iterable[dict[str, Any]] = bundle.get("objects", [])
    objects = list(objects)
    collection = next((o for o in objects if o.get("type") == "x-mitre-collection"), None)
    if collection is None or not collection.get("x_mitre_version"):
        raise ValueError("not an ATT&CK bundle: no x-mitre-collection with x_mitre_version")

    tactic_names: dict[str, str] = {}
    for o in objects:
        if o.get("type") == "x-mitre-tactic" and _is_live(o) and o.get("x_mitre_shortname"):
            tactic_names[o["x_mitre_shortname"]] = o["name"]
    matrix = next((o for o in objects if o.get("type") == "x-mitre-matrix" and _is_live(o)), None)
    by_stix = {o["id"]: o for o in objects if o.get("type") == "x-mitre-tactic"}
    order = [by_stix[r]["x_mitre_shortname"] for r in (matrix or {}).get("tactic_refs", []) if r in by_stix]
    rank = {name: i for i, name in enumerate(order)}

    live: dict[str, tuple[dict[str, Any], str | None]] = {}
    for o in objects:
        if o.get("type") != "attack-pattern" or not _is_live(o):
            continue
        attack_id, url = _attack_id(o)
        if attack_id:
            live[attack_id] = (o, url)

    techniques: list[Technique] = []
    for attack_id, (o, url) in sorted(live.items()):
        is_sub = "." in attack_id
        parent_id = attack_id.split(".")[0] if is_sub else None
        if is_sub and parent_id not in live:
            continue  # a sub-technique whose parent is gone is not citable on its own
        phases = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        phases = sorted(dict.fromkeys(phases), key=lambda p: rank.get(p, len(rank)))
        parent_name = live[parent_id][0]["name"] if parent_id else None
        techniques.append(
            Technique(
                id=attack_id,
                name=o["name"],
                full_name=f"{parent_name}: {o['name']}" if parent_name else o["name"],
                is_subtechnique=is_sub,
                parent_id=parent_id,
                tactics=phases,
                tactic_names=[tactic_names.get(p, p) for p in phases],
                platforms=list(o.get("x_mitre_platforms", [])),
                description=o.get("description", ""),
                url=url,
                stix_id=o["id"],
                modified=o.get("modified"),
            )
        )
    return Release(
        attack_version=str(collection["x_mitre_version"]),
        spec_version=bundle.get("spec_version") or collection.get("spec_version"),
        modified=collection.get("modified"),
        techniques=techniques,
    )


def save_techniques(release: Release, path: Path = TECHNIQUES_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(release.model_dump_json(indent=1) + "\n", encoding="utf-8")


def load_techniques(path: Path = TECHNIQUES_PATH) -> Release:
    """The filtered list written by ``scripts/download_mitre.py``."""
    if not path.exists():
        raise FileNotFoundError(f"{path} is missing; run scripts/download_mitre.py first")
    return Release.model_validate(json.loads(path.read_text(encoding="utf-8")))
