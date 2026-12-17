"""Human review: the graph stops here until an analyst decides.

``interrupt`` pauses the graph and its checkpoint keeps the whole state, so the wait can
last through a restart. On resume LangGraph runs the node again from the top, so nothing
before ``interrupt`` may have a side effect.
"""

from datetime import UTC, datetime
from typing import Any, Literal

from langgraph.types import interrupt

from app.orchestration.state import IncidentState
from app.schemas.approval import Review


def review_request(state: IncidentState) -> dict[str, Any]:
    """What the analyst is asked to decide on (the full state stays in the checkpoint)."""
    alert = state.get("alert") or {}
    verdict = state.get("llm_verdict") or {}
    return {
        "incident_id": state["incident_id"],
        "host": alert.get("host"),
        "rule_title": alert.get("rule_title"),
        "technique_id": verdict.get("technique_id") or alert.get("technique_id"),
        "confidence": state.get("confidence"),
        "proposed_action": state.get("action"),
    }


def human_review(state: IncidentState) -> dict[str, Any]:
    """Graph node: pause, then record what the analyst decided."""
    review = Review.model_validate(interrupt(review_request(state)))
    answer = review.model_dump(mode="json")
    entry = {"at": datetime.now(UTC).isoformat(), "actor": review.analyst, "event": "reviewed",
             "details": {"decision": review.decision, "comment": review.comment}}
    return {"review": answer, "audit": [*state.get("audit", []), entry]}


def after_human(state: IncidentState) -> Literal["bouncer", "end"]:
    """Only an explicit approval reaches the Bouncer. Rejected and escalated incidents end without an action."""
    return "bouncer" if (state.get("review") or {}).get("decision") == "approve" else "end"
