"""Write the frontend's offline mock data from the real replay slices (no database, no network).

For each of the 6 section 8 scenarios: the alert the Watcher raises (``services/sample_alerts.py``),
the events behind it, a few other events from the same slice, and the acting process's parent
chain. Plus a sample of the background slices for normal traffic. Only the fields the UI shows
are kept, and the one-line ``message`` is made by the backend's own ``describe_event``, so the
mocks read exactly like the live Logs page.

Times are offsets (ms) from the slice's first event; the mocks re-stamp them to "now".

Run from the repo root after the replay slices change:
  backend\\.venv\\Scripts\\python.exe scripts\\export_mock_events.py
"""

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import yaml  # noqa: E402

from app.ingest.describe import describe_event  # noqa: E402
from app.ingest.normalize import normalize_file  # noqa: E402
from app.schemas.event import NormalizedEvent  # noqa: E402
from app.services.event_pipeline import REPLAY_DIR  # noqa: E402
from app.services.sample_alerts import SCENARIOS, sample_alert  # noqa: E402

OUT = ROOT / "frontend" / "src" / "mocks" / "data" / "sysmon.json"
OTHER_PER_SCENARIO = 24  # slice events that are not part of the alert
BACKGROUND_PER_SLICE = 30
CHAIN_DEPTH = 3
KEEP = (  # Sysmon fields worth showing; the rest (hashes, call traces, ...) only add weight
    "EventRecordID", "UtcTime", "ProcessGuid", "ProcessId", "Image", "CommandLine", "CurrentDirectory", "User", "IntegrityLevel",
    "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser",
    "SourceProcessGuid", "SourceProcessGUID", "SourceProcessId", "SourceImage", "SourceUser", "TargetProcessGuid", "TargetProcessGUID",
    "TargetProcessId", "TargetImage",
    "TargetUser", "GrantedAccess", "TargetFilename", "TargetObject", "Details", "EventType", "PipeName",
    "SourceIp", "SourcePort", "DestinationIp", "DestinationPort", "DestinationHostname", "Protocol", "Initiated", "QueryName",
)
MAX_VALUE = 400


def mock_event(e: NormalizedEvent, start_ms: float) -> dict[str, Any]:
    parsed = {k: (v if len(v) <= MAX_VALUE else v[:MAX_VALUE] + "…") for k, v in e.parsed.items() if k in KEEP and v}
    return {
        "offset_ms": round(e.timestamp.timestamp() * 1000 - start_ms),
        "host": e.host, "event_id": e.event_id, "process": e.process, "parent_process": e.parent_process,
        "command_line": e.command_line, "user": e.user, "src_ip": e.src_ip, "dst_ip": e.dst_ip,
        "parsed": parsed, "message": describe_event(e),
    }


def spread(items: list[Any], n: int) -> list[Any]:
    """n items evenly spread over the list, in order (all of them if there are fewer)."""
    if len(items) <= n:
        return items
    return [items[round(i * (len(items) - 1) / (n - 1))] for i in range(n)]


def varied(events: list[NormalizedEvent], n: int) -> list[NormalizedEvent]:
    """Up to n events, every event type represented, then spread over time (deterministic)."""
    by_type: dict[int, list[NormalizedEvent]] = {}
    for e in events:
        by_type.setdefault(e.event_id, []).append(e)
    share = max(1, n // max(1, len(by_type)))
    picked = {id(x) for group in by_type.values() for x in spread(group, share)}
    chosen = [e for e in events if id(e) in picked]
    return spread(chosen, n)


def chain_of(lead: NormalizedEvent, events: list[NormalizedEvent], start_ms: float) -> dict[str, Any] | None:
    """The acting process and its ancestors from the slice's process-create events (as fetch_context would)."""
    p = lead.parsed
    guid = p.get("ProcessGuid") or p.get("SourceProcessGuid") or p.get("SourceProcessGUID")  # EventID 10 writes GUID
    if not guid:
        return None
    created = {e.parsed.get("ProcessGuid"): e for e in events if e.event_id == 1}
    links: list[dict[str, Any]] = []
    current: str | None = guid
    child: NormalizedEvent | None = None
    if guid not in created:  # created before the slice: known only from the event that shows it acting
        links.append({"process_guid": guid, "process_id": lead.parsed.get("ProcessId") or lead.parsed.get("SourceProcessId"),
                      "image": lead.process, "command_line": lead.command_line, "user": lead.user,
                      "offset_ms": round(lead.timestamp.timestamp() * 1000 - start_ms), "source": "event"})
        current = None
    while current and len(links) < CHAIN_DEPTH + 1:
        e = created.get(current)
        if e is not None:
            links.append({"process_guid": current, "process_id": e.parsed.get("ProcessId"), "image": e.process,
                          "command_line": e.command_line, "user": e.user,
                          "offset_ms": round(e.timestamp.timestamp() * 1000 - start_ms), "source": "process_create"})
            child, current = e, e.parsed.get("ParentProcessGuid")
        elif child is not None:  # started before logging began: known only from its child
            links.append({"process_guid": current, "process_id": child.parsed.get("ParentProcessId"), "image": child.parent_process,
                          "command_line": child.parsed.get("ParentCommandLine"), "user": child.parsed.get("ParentUser"),
                          "offset_ms": None, "source": "parent_fields"})
            break
        else:
            break
    return {"process_guid": guid, "links": links, "truncated": len(links) > CHAIN_DEPTH} if links else None


def main() -> int:
    manifest = yaml.safe_load((REPLAY_DIR / "manifest.yaml").read_text(encoding="utf-8"))
    info = {s["scenario"]: s for s in manifest["scenarios"] if s["scenario"] != "background"}
    scenarios: dict[str, Any] = {}
    for scenario in SCENARIOS:
        events = list(normalize_file(REPLAY_DIR / "attacks" / f"{scenario}.xml", scenario=scenario))
        start = events[0].timestamp.timestamp() * 1000
        sample = sample_alert(scenario)
        mine = {(e["host"], e["parsed"].get("EventRecordID")) for e in sample.events}
        in_alert = [e for e in events if (e.host, e.parsed.get("EventRecordID")) in mine]
        others = [e for e in events if (e.host, e.parsed.get("EventRecordID")) not in mine]
        a = sample.alert
        scenarios[scenario] = {
            "name": info.get(scenario, {}).get("name", scenario),
            "expected_route": info.get(scenario, {}).get("expected_route"),
            "alert": {"host": a.host, "correlation_key": a.correlation_key, "rule_title": a.rule_title, "rule_file": a.rule_file,
                      "technique_id": a.technique_id, "technique_name": a.technique_name, "severity": a.severity,
                      "detection": a.detection, "rule_hits": [h.model_dump(mode="json") for h in a.rule_hits],
                      "mitre_hints": a.mitre_hints},
            "events": [mock_event(e, start) for e in in_alert],
            "other": [mock_event(e, start) for e in varied(others, OTHER_PER_SCENARIO)],
            "chain": chain_of(in_alert[0], events, start),
        }
    background = []
    for f in sorted((REPLAY_DIR / "background").glob("*.xml")):
        events = list(normalize_file(f, scenario="background"))
        start = events[0].timestamp.timestamp() * 1000
        background += [mock_event(e, start) for e in varied(events, BACKGROUND_PER_SLICE)]

    OUT.parent.mkdir(parents=True, exist_ok=True)
    data = {"_note": "Generated by scripts/export_mock_events.py from data/replay. Do not edit by hand.",
            "scenarios": scenarios, "background": background}
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    n = sum(len(s["events"]) + len(s["other"]) for s in scenarios.values())
    print(f"wrote {OUT.relative_to(ROOT)}: {n} scenario events, {len(background)} background events, {OUT.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
