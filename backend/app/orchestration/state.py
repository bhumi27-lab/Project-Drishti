"""Shared LangGraph state passed between nodes."""

from typing import Literal, TypedDict


class IncidentState(TypedDict):
    incident_id: str
    alert: dict  # schemas.alert.AlertOut as JSON
    events: list[dict]  # the alert's own events (the evidence); related_events is extra context fetched later
    sigma_hint: dict  # Tier-1 hit: rules (id, title, level, MITRE tags) and technique ids; a hint, not a verdict (schemas.alert.SigmaHint)
    related_events: list[dict]  # from fetch_context: events (kind "event") and parent chains (kind "process_chain")
    mitre_matches: list[dict]
    llm_verdict: dict  # schemas.verdict.DetectiveVerdict fields + route / reason / provider / model / attempts
    context_requests: int  # loop counter, max 2
    confidence: float  # 0-1 from the gate
    confidence_breakdown: dict
    decision: Literal["auto", "human", "dismiss"]
    action: dict | None  # schemas.action.PlannedAction, plus "result" (ActionResult) once the Bouncer had it
    review: dict | None  # schemas.approval.Review: what the analyst decided; None if nobody was asked
    audit: list[dict]


def new_incident_state(incident_id: str, alert: dict, events: list[dict], sigma_hint: dict) -> IncidentState:
    """A fresh state. The full graph starts with ``alert = {"id": ...}`` and its Watcher node loads the rest."""
    return IncidentState(
        incident_id=incident_id,
        alert=alert,
        events=events,
        sigma_hint=sigma_hint,
        related_events=[],
        mitre_matches=[],
        llm_verdict={},
        context_requests=0,
        confidence=0.0,
        confidence_breakdown={},
        decision="human",  # until the gate decides; anything that fails early stays with a human
        action=None,
        review=None,
        audit=[],
    )
