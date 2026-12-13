"""The alert each replay scenario raises, built offline (no database): for scripts and tests.

The attack slice runs through the Watcher's detection (Sigma + the manifest's stand-ins)
and the detections for the scenario's own technique (its correlation key) become one
``AlertOut``, exactly as the live Watcher would merge them, plus the events behind it.
"""

import uuid
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from pydantic import BaseModel

from app.agents.watcher import (
    _RANK,
    WatcherLite,
    correlation_key,
    fallback_techniques_from_manifest,
    merge_rule_hit,
    mitre_hints_of,
)
from app.ingest.normalize import normalize_file
from app.ingest.slicing import load_sigma_rules
from app.schemas.alert import AlertOut
from app.services.event_pipeline import REPLAY_DIR, SIGMA_RULES_DIR

SCENARIOS = ("T1003.001", "T1021.002", "T1033", "T1053.005", "T1055", "T1059")


class SampleAlert(BaseModel):
    scenario: str
    alert: AlertOut
    events: list[dict[str, Any]]  # the events behind the alert (NormalizedEvent fields, without raw XML)


@lru_cache(maxsize=1)
def _watcher() -> WatcherLite:
    return WatcherLite(None, None, load_sigma_rules(SIGMA_RULES_DIR), fallback_techniques_from_manifest(REPLAY_DIR))  # type: ignore[arg-type]


def sample_alert(scenario: str) -> SampleAlert:
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; one of {SCENARIOS}")
    key = scenario.split(".")[0]
    watcher = _watcher()
    rule_hits: list[dict] = []
    events = []
    lead = None
    for i, event in enumerate(normalize_file(REPLAY_DIR / "attacks" / f"{scenario}.xml", scenario=scenario)):
        mine = [d for d in watcher.detect(event) if correlation_key(d) == key]
        if not mine:
            continue
        record = event.parsed.get("EventRecordID") or str(i)
        event = event.model_copy(update={"id": uuid.uuid5(uuid.NAMESPACE_URL, f"drishti-sample-{scenario}-{record}")})  # stable
        events.append(event)
        for d in mine:
            rule_hits = merge_rule_hit(rule_hits, d)
            if lead is None or _RANK[d.severity] > _RANK[lead.severity]:
                lead = d
    if lead is None:
        raise RuntimeError(f"no detection for {scenario} in its slice")
    times = [e.timestamp for e in events]
    alert = AlertOut(
        id=uuid.uuid5(uuid.NAMESPACE_URL, f"drishti-sample-{scenario}"),  # stable across runs
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        host=events[0].host,
        correlation_key=key,
        rule_title=lead.rule_title,
        rule_file=lead.rule_file,
        technique_id=lead.technique_id,
        technique_name=lead.technique_name,
        severity=lead.severity,
        detection="sigma" if any(h["detection"] == "sigma" for h in rule_hits) else "fallback",
        anomaly_score=None,
        status="new",
        first_seen=min(times),
        last_seen=max(times),
        event_ids=[e.id for e in events],
        hit_count=len(events),
        scenario=scenario,
        rule_hits=rule_hits,  # type: ignore[arg-type]
        mitre_hints=mitre_hints_of(rule_hits),
    )
    return SampleAlert(scenario=scenario, alert=alert, events=[e.model_dump(mode="json", exclude={"raw"}) for e in events])
