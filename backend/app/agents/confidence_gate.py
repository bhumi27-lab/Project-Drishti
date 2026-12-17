"""Confidence Gate (DECIDE): combine evidence into a score and route the incident.

confidence = 0.30*anomaly + 0.30*mitre_similarity + 0.30*llm_confidence + 0.10*history
>= threshold (0.80) and malicious -> auto; 0.40..threshold -> human; else dismiss.
"""

from datetime import UTC, datetime
from typing import Any, Literal

from app.orchestration.state import IncidentState


def _audit(event: str, details: dict[str, Any]) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "actor": "gate", "event": event, "details": details}


def decide(state: IncidentState) -> dict[str, Any]:
    """Graph node: compute confidence, confidence_breakdown and decision."""
    # TODO (Phase 6 item 2): the scoring function. Until it exists nothing is scored, so a person decides.
    entry = _audit("gate_decision", {"decision": "human", "reason": "the gate does not score yet"})
    return {"decision": "human", "audit": [*state.get("audit", []), entry]}


def after_gate(state: IncidentState) -> Literal["bouncer", "human_review", "dismiss"]:
    """auto -> Bouncer, dismiss -> dismissed, anything else -> a person."""
    decision = state.get("decision")
    if decision == "auto":
        return "bouncer"
    if decision == "dismiss":
        return "dismiss"
    return "human_review"


def dismiss(state: IncidentState) -> dict[str, Any]:
    """Graph node: close a benign, low-confidence incident. No action, but it is on the record."""
    entry = _audit("dismissed", {"confidence": state.get("confidence"), "reason": "low confidence and not malicious"})
    return {"action": None, "audit": [*state.get("audit", []), entry]}
