"""Bouncer (DEFEND): executes a controlled response through a mitigation adapter.

Simulated by default. Never blocks localhost, the gateway or allowlisted IPs.
Every action is written to the audit log.
"""

from datetime import UTC, datetime
from typing import Any, Literal

from app.orchestration.state import IncidentState


def respond(state: IncidentState) -> dict[str, Any]:
    """Graph node: execute the approved action and record the result in state.action."""
    # TODO (Phase 6 item 4): pick the adapter from settings, apply the allowlist guard, execute.
    entry = {"at": datetime.now(UTC).isoformat(), "actor": "bouncer", "event": "action_not_executed",
             "details": {"action": state.get("action"), "reason": "the Bouncer has no actions yet"}}
    return {"decision": "human", "audit": [*state.get("audit", []), entry]}


def after_bouncer(state: IncidentState) -> Literal["human_review", "end"]:
    """An automatic action that was not carried out goes to a person. One a person approved ends here either way."""
    if state.get("decision") != "auto" and not state.get("review"):
        return "human_review"
    return "end"
