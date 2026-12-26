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


def waiting_reason(values: dict[str, Any]) -> str | None:
    """Why a person is asked, in one line: the most specific reason the state holds."""
    result = (values.get("action") or {}).get("result") or {}
    if result.get("status") == "refused":
        return f"the Bouncer refused the action: {result.get('detail')}"
    if (values.get("confidence_breakdown") or {}).get("reason"):
        return values["confidence_breakdown"]["reason"]
    return (values.get("llm_verdict") or {}).get("reason")


def request_review(state: IncidentState) -> dict[str, Any]:
    """Graph node just before the pause: puts the hand-over to a person, and why, on the record."""
    entry = {"at": datetime.now(UTC).isoformat(), "actor": "orchestrator", "event": "awaiting_review",
             "details": {"reason": waiting_reason(state), "proposed_action": state.get("action")}}
    return {"audit": [*state.get("audit", []), entry]}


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
        "reason": waiting_reason(state),
    }


def human_review(state: IncidentState) -> dict[str, Any]:
    """Graph node: pause, then record what the analyst decided."""
    review = Review.model_validate(interrupt(review_request(state)))
    answer = review.model_dump(mode="json")
    entry = {"at": datetime.now(UTC).isoformat(), "actor": review.analyst, "event": "reviewed",
             "details": {"decision": review.decision, "comment": review.comment}}
    return {"review": answer, "audit": [*state.get("audit", []), entry]}


def after_human(state: IncidentState) -> Literal["bouncer", "end"]:
    """Only "approve" reaches the Bouncer. Confirmed without action, rejected and escalated incidents end without one."""
    return "bouncer" if (state.get("review") or {}).get("decision") == "approve" else "end"
