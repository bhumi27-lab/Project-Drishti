"""Cut the full Sysmon recordings into small replay slices in data/replay/.

Reads backend/app/scan_service/Logs/*.log (Git LFS, never modified) and writes:
  data/replay/attacks/<technique>.xml     a few hundred events around each attack
  data/replay/background/<log>_<host>.xml normal stretches with no detections
  data/replay/manifest.yaml               scenario, file, attack window, expected route + action

Run from the repo root:  backend\\.venv\\Scripts\\python.exe scripts\\slice_logs.py [--dry-run]
See docs/PROJECT_PLAN.md sections 7.7 and 8.
"""

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.ingest.slicing import (  # noqa: E402
    MARGIN_SECONDS,
    MAX_BYTES,
    MAX_EVENTS,
    EventMeta,
    anchor_weights,
    collect_raw,
    load_sigma_rules,
    pick_attack_slice,
    pick_background_slices,
    scan_log,
    write_slice_xml,
)
from app.ingest.sysmon_xml import LfsPointerError, SysmonParseError  # noqa: E402

LOGS_DIR = ROOT / "backend" / "app" / "scan_service" / "Logs"
RULES_DIR = ROOT / "backend" / "app" / "scan_service" / "Rules"
OUT_DIR = ROOT / "data" / "replay"

# Names, routes and actions: docs/PROJECT_PLAN.md section 8 (routes are proposals until Phase 8).
SCENARIOS: list[dict[str, object]] = [
    {"technique": "T1003.001", "name": "LSASS memory dumping", "route": "auto", "actions": ["kill_process", "isolate_host"]},
    {"technique": "T1021.002", "name": "PsExec lateral movement", "route": "human", "actions": ["block_ip"]},
    {"technique": "T1033", "name": "whoami discovery", "route": "dismiss", "actions": []},
    {"technique": "T1053.005", "name": "Scheduled task", "route": "human", "actions": ["kill_process"]},
    {"technique": "T1055", "name": "Process injection", "route": "auto", "actions": ["kill_process", "isolate_host"]},
    {"technique": "T1059", "name": "Encoded PowerShell", "route": "auto", "actions": ["kill_process"]},
]


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _span(events: list[EventMeta]) -> float:
    return round(events[-1].t - events[0].t, 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--logs-dir", type=Path, default=LOGS_DIR)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    parser.add_argument("--dry-run", action="store_true", help="show what would be cut, write nothing")
    args = parser.parse_args()

    rules = load_sigma_rules(RULES_DIR)
    print(f"Sigma rules loaded: {len(rules.loaded)}/{len(rules.loaded) + len(rules.failed)}")
    if rules.failed:
        print(f"  engine skipped (cannot load, Phase 4): {', '.join(rules.failed)}")

    attacks: list[dict[str, object]] = []
    backgrounds: list[dict[str, object]] = []
    writes: list[tuple[Path, Path, list[int]]] = []  # (source log, output file, event idx in time order)
    problems = 0

    for sc in SCENARIOS:
        technique = str(sc["technique"])
        src = args.logs_dir / f"{technique}.log"
        print(f"\n[{technique}] {sc['name']}: scanning {src.name} ...", flush=True)
        try:
            metas, errors = scan_log(src, rules.matchers)
        except (LfsPointerError, SysmonParseError) as exc:
            print(f"  ERROR: {exc}")
            return 2

        weights, anchor_kind = anchor_weights(metas, technique, rules)
        sl = pick_attack_slice(metas, weights)
        if sl is None:
            print("  WARNING: no anchor events found, no attack slice written")
            problems += 1
        else:
            rel = f"attacks/{technique}.xml"
            sigma_hits = sorted({r for e in sl.anchors for r in e.rules if r.startswith(f"t{technique.split('.')[0][1:]}_")})
            print(
                f"  attack: {len(sl.events)} events on {sl.host}, {len(sl.anchors)} anchors "
                f"({anchor_kind}), span {_span(sl.events)} s"
            )
            attacks.append(
                {
                    "scenario": technique,
                    "name": sc["name"],
                    "file": rel,
                    "source_log": src.name,
                    "host": sl.host,
                    "events": len(sl.events),
                    "bytes": sum(e.size for e in sl.events),  # raw XML; the file is slightly larger
                    "span_seconds": _span(sl.events),
                    "anchor": anchor_kind,
                    "sigma_rules": sigma_hits,
                    "attack_window": {"start": _iso(min(e.t for e in sl.anchors)), "end": _iso(max(e.t for e in sl.anchors))},
                    "attack_event_record_ids": [e.record_id for e in sl.anchors],
                    "sigma_match_errors": errors,
                    "expected_route": sc["route"],
                    "expected_actions": sc["actions"],
                }
            )
            writes.append((src, args.out_dir / rel, [e.idx for e in sl.events]))

        for bg in pick_background_slices(metas):
            host_short = bg.host.split(".")[0]
            rel = f"background/{technique}_{host_short}.xml"
            print(f"  background: {len(bg.events)} events on {bg.host}, {bg.distinct_event_ids} event types, span {_span(bg.events)} s")
            backgrounds.append(
                {
                    "scenario": "background",
                    "file": rel,
                    "source_log": src.name,
                    "host": bg.host,
                    "events": len(bg.events),
                    "bytes": sum(e.size for e in bg.events),
                    "span_seconds": _span(bg.events),
                    "distinct_event_ids": bg.distinct_event_ids,
                }
            )
            writes.append((src, args.out_dir / rel, [e.idx for e in bg.events]))

    manifest = {
        "version": 1,
        "generated_by": "scripts/slice_logs.py",
        "limits": {"max_events": MAX_EVENTS, "max_bytes": MAX_BYTES, "background_margin_seconds": MARGIN_SECONDS},
        "sigma": {"rules_loaded": rules.loaded, "rules_failed_to_load": rules.failed},
        "scenarios": attacks,
        "background": backgrounds,
    }

    if args.dry_run:
        print("\n--dry-run: nothing written")
        return 1 if problems else 0

    for src, out, ordered in writes:
        raws = collect_raw(src, set(ordered))  # one extra read of the log per slice
        write_slice_xml(out, (raws[i] for i in ordered))
    manifest_path = args.out_dir / "manifest.yaml"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True), encoding="utf-8")

    written = {out.relative_to(args.out_dir).as_posix() for _, out, _ in writes}
    for sub in ("attacks", "background"):
        for stale in sorted((args.out_dir / sub).glob("*.xml")):
            if stale.relative_to(args.out_dir).as_posix() not in written:
                print(f"NOTE: {stale} is not in the new manifest (stale?) - delete it by hand if so")
    print(f"\nWrote {len(writes)} slices + {manifest_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
