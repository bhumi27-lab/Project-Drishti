"""Label every replayed event by where its process came from (docs/PROJECT_PLAN.md, Phase 8).

The labels must not depend on the detector they will judge. They come from the process tree
(Sysmon ProcessGuid -> ParentProcessGuid) and the written decisions in ``datasets/origins.yaml``,
never from Sigma rules, fallback checks or the attack ids in the replay manifest (those were
picked by the same rules the Watcher uses, so they would score 100% by construction).

  python evaluation/labelling.py build    write datasets/events.csv (refused once locked)
  python evaluation/labelling.py summary  counts per slice and group
  python evaluation/labelling.py lock     freeze events.csv, origins.yaml, alerts.yaml and the slices
  python evaluation/labelling.py check    fail if any of them changed since the lock

Run with backend\\.venv\\Scripts\\python.exe from the repo root.
"""

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.ingest.normalize import normalize_file  # noqa: E402
from app.schemas.event import NormalizedEvent  # noqa: E402

REPLAY = ROOT / "data" / "replay"
DATASETS = ROOT / "evaluation" / "datasets"
ORIGINS, EVENTS, ALERTS, LOCK = (DATASETS / n for n in ("origins.yaml", "events.csv", "alerts.yaml", "labels.lock.json"))

Label = Literal["attack", "background", "uncertain"]
LABELS: tuple[Label, ...] = ("attack", "background", "uncertain")
FIELDS = ["slice", "record_id", "sysmon_event", "time", "host", "process", "pid", "parent_process", "command_line", "target",
          "label", "group", "reason"]

# Installed software. Anything else needs a line in origins.yaml or it is "uncertain".
TRUSTED = ("c:\\windows\\", "c:\\program files\\", "\\systemroot\\", "\\\\?\\c:\\windows\\")


class LabelError(RuntimeError):
    """The decisions do not fit the slices, or a locked label changed."""


@dataclass(frozen=True)
class Origin:
    label: Label
    group: str
    why: str


def base(path: str | None) -> str:
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1]


def guid_of(p: dict[str, Any]) -> str:
    """The process that acted: the source of a process access or remote thread, else the event's process."""
    return p.get("SourceProcessGUID") or p.get("SourceProcessGuid") or p.get("ProcessGuid") or ""


def pid_of(p: dict[str, Any]) -> int:
    return int(p.get("SourceProcessId") or p.get("ProcessId") or -1)


def target_of(p: dict[str, Any]) -> str:
    if p.get("DestinationIp"):
        return f"{p['DestinationIp']}:{p.get('DestinationPort', '')}"
    return next((str(p[k]) for k in ("TargetImage", "TargetFilename", "TargetObject", "PipeName", "QueryName", "ImageLoaded") if p.get(k)), "")


def _matches(entry: dict[str, Any], e: NormalizedEvent) -> bool:
    return entry["pid"] == pid_of(e.parsed) and entry["name"].lower() == base(e.process).lower()


def label_slice(name: str, events: list[NormalizedEvent], decisions: dict[str, Any]) -> list[Origin]:
    """One origin per event. Raises ``LabelError`` if a decision names a process the slice does not have."""
    listed = decisions.get("processes") or []
    children = decisions.get("children_of") or []
    objects = decisions.get("objects") or []
    seeds: dict[str, Origin] = {}
    parents: dict[str, str] = {}
    child_rule: dict[str, Origin] = {}
    for entry, into in [(x, seeds) for x in listed] + [(x, child_rule) for x in children]:
        guids = {guid_of(e.parsed) for e in events if _matches(entry, e)}
        if len(guids) != 1:
            raise LabelError(f"{name}: {entry['name']} pid {entry['pid']} is {len(guids)} processes in the slice, expected 1")
        into[guids.pop()] = Origin(entry["label"], entry["group"], entry["why"])
    for e in events:
        if e.event_id == 1:
            parents[e.parsed["ProcessGuid"]] = e.parsed.get("ParentProcessGuid") or ""

    def inherited(guid: str) -> Origin | None:
        seen: set[str] = set()
        first = guid
        while guid and guid not in seen:
            seen.add(guid)
            if guid in seeds:
                o = seeds[guid]
                return o if guid == first else Origin(o.label, o.group, f"started by: {o.why}")
            parent = parents.get(guid, "")
            if parent in child_rule:
                return child_rule[parent]
            guid = parent
        return None

    out: list[Origin] = []
    used: set[int] = set()
    for e in events:
        hit = next((i for i, o in enumerate(objects) if _matches(o, e)
                    and ("event_id" not in o or o["event_id"] == e.event_id)
                    and ("text" not in o or o["text"].lower() in target_of(e.parsed).lower())), None)
        if hit is not None:
            used.add(hit)
            o = objects[hit]
            out.append(Origin(o["label"], o["group"], o["why"]))
            continue
        origin = inherited(guid_of(e.parsed))
        if origin is None:
            image = (e.process or "").lower()
            if image.startswith("<unknown"):
                origin = Origin("uncertain", "unknown_process", "Sysmon could not name the process")
            elif image == "system" or image.startswith(TRUSTED):
                origin = Origin("background", "system_activity", "installed software, not started by the test or the implant")
            else:
                origin = Origin("uncertain", "untrusted_image", "outside the trusted folders and not explained by the slice")
        out.append(origin)
    if len(used) != len(objects):
        raise LabelError(f"{name}: an 'objects' decision matches no event")
    return out


def slices() -> list[str]:
    manifest = yaml.safe_load((REPLAY / "manifest.yaml").read_text(encoding="utf-8"))
    return [s["file"] for s in [*manifest["scenarios"], *manifest["background"]]]


def load_origins() -> dict[str, Any]:
    data = yaml.safe_load(ORIGINS.read_text(encoding="utf-8"))
    known = set(data["groups"])
    for name, decisions in data["slices"].items():
        for entry in [x for part in decisions.values() for x in part]:
            if entry["label"] not in LABELS or entry["group"] not in known:
                raise LabelError(f"{name}: bad label or group in {entry}")
    return data


def rows() -> Iterator[dict[str, Any]]:
    decisions = load_origins()["slices"]
    names = slices()
    if unknown := set(decisions) - set(names):
        raise LabelError(f"origins.yaml names slices that do not exist: {sorted(unknown)}")
    for name in names:
        events = list(normalize_file(REPLAY / name, scenario=None))
        ids = [e.parsed["EventRecordID"] for e in events]
        if len(set(ids)) != len(ids):
            raise LabelError(f"{name}: record ids are not unique")
        for e, o in zip(events, label_slice(name, events, decisions.get(name) or {}), strict=True):
            yield {"slice": name, "record_id": e.parsed["EventRecordID"], "sysmon_event": e.event_id,
                   "time": e.parsed.get("OriginalTime") or e.timestamp.isoformat(), "host": e.host, "process": base(e.process),
                   "pid": pid_of(e.parsed), "parent_process": base(e.parent_process),
                   "command_line": " ".join((e.command_line or "").split())[:200], "target": target_of(e.parsed)[:200],
                   "label": o.label, "group": o.group, "reason": o.why}


def read_events() -> list[dict[str, str]]:
    with EVENTS.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


# --- the lock ---------------------------------------------------------------------------------------


def digest(path: Path) -> str:
    """SHA-256 with line endings normalised, so a Windows checkout does not look like a change."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def locked_files() -> dict[str, Path]:
    files = [ORIGINS, EVENTS, ALERTS, *(REPLAY / n for n in slices())]
    return {f.relative_to(ROOT).as_posix(): f for f in files}


def lock() -> None:
    if LOCK.exists():
        raise LabelError("the labels are already locked")
    LOCK.write_text(json.dumps({"locked_at": datetime.now(UTC).isoformat(timespec="seconds"),
                                "sha256": {n: digest(p) for n, p in locked_files().items()}}, indent=2) + "\n", encoding="utf-8")


def check_lock() -> dict[str, Any]:
    """The lock, if every locked file is unchanged. ``run_eval.py`` calls this before it scores anything."""
    if not LOCK.exists():
        raise LabelError("the labels are not locked yet")
    data = json.loads(LOCK.read_text(encoding="utf-8"))
    changed = [n for n, p in locked_files().items() if data["sha256"].get(n) != digest(p)]
    if changed:
        raise LabelError(f"changed since the labels were locked: {', '.join(changed)}")
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["build", "summary", "lock", "check"])
    cmd = ap.parse_args().command
    if cmd == "build":
        if LOCK.exists():
            raise LabelError("the labels are locked; they are not changed after scoring")
        data = list(rows())
        with EVENTS.open("w", encoding="utf-8-sig", newline="") as f:  # BOM: Excel opens it correctly
            writer = csv.DictWriter(f, FIELDS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(data)
        print(f"{len(data)} events -> {EVENTS.relative_to(ROOT)}")
    elif cmd == "lock":
        lock()
    elif cmd == "check":
        print(f"labels unchanged since {check_lock()['locked_at']}")
    if cmd in ("build", "summary"):
        events = read_events()
        print(f"\n{'slice':40}{'attack':>8}{'backgr.':>9}{'uncertain':>11}{'total':>7}")
        for name in dict.fromkeys(r["slice"] for r in events):
            n = Counter(r["label"] for r in events if r["slice"] == name)
            print(f"{name:40}{n['attack']:>8}{n['background']:>9}{n['uncertain']:>11}{n.total():>7}")
        n = Counter(r["label"] for r in events)
        print(f"{'all':40}{n['attack']:>8}{n['background']:>9}{n['uncertain']:>11}{n.total():>7}\n")
        for (label, group, name), c in sorted(Counter((r["label"], r["group"], r["slice"]) for r in events if r["group"] != "system_activity").items()):
            print(f"{label:11}{group:20}{name:34}{c:>4}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
