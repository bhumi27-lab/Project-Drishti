"""Bouncer (DEFEND): carries out one approved action, or refuses it.

Simulated only: the adapter writes rows the replayer honours, nothing real is touched.
Before anything happens the Bouncer checks for itself that the action was approved
(by the gate or by an analyst) and that the target is not protected. A refusal is
recorded like an action and goes to a person, also when a person had approved it.
"""

import logging
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from sqlalchemy import select

from app.core.config import Settings
from app.db.investigation_models import Action
from app.mitigation.base import MitigationAdapter
from app.mitigation.guard import refusal
from app.mitigation.simulated import SimulatedAdapter
from app.orchestration.state import IncidentState
from app.services.containment_service import containment_changed
from app.services.runtime_settings import current_settings
from app.schemas.action import ActionResult, PlannedAction

if TYPE_CHECKING:
    from sqlalchemy.orm import Session, sessionmaker

log = logging.getLogger(__name__)


def _audit(event: str, details: dict[str, Any]) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "actor": "bouncer", "event": event, "details": details}


def get_adapter(settings: Settings) -> MitigationAdapter | None:
    """None for ``MITIGATION_MODE=real``: no real adapter exists, and simulating instead would be a false report."""
    return SimulatedAdapter() if settings.MITIGATION_MODE == "simulated" else None


def approved_by(state: IncidentState) -> Literal["bouncer", "analyst"] | None:
    """Who may be named for this action: the analyst who approved it, the Bouncer on an auto decision, or nobody."""
    review = state.get("review")
    if review:
        return "analyst" if review.get("decision") == "approve" else None
    return "bouncer" if state.get("decision") == "auto" else None


def _reason(state: IncidentState) -> str:
    verdict = state.get("llm_verdict") or {}
    technique = " ".join(str(v) for v in (verdict.get("technique_id"), verdict.get("technique_name")) if v)
    return f"{technique or (state.get('alert') or {}).get('rule_title') or 'incident'}, confidence {state.get('confidence', 0.0):.2f}"


def respond(state: IncidentState, session_factory: "sessionmaker[Session] | None" = None,
            settings: Settings | None = None) -> dict[str, Any]:
    """Graph node: execute or refuse ``state.action`` and put the result in it."""
    from app.db.session import SessionLocal

    settings = settings or current_settings()  # the dashboard's mode, never beyond .env
    audit = list(state.get("audit", []))
    if not state.get("action"):
        return {"decision": "human", "audit": [*audit, _audit("no_action", {"reason": "there is no action to execute"})]}

    action = PlannedAction.model_validate(state["action"])
    investigation_id = uuid.UUID(state["incident_id"])
    executed_by = approved_by(state)
    adapter = get_adapter(settings)
    if executed_by is None:
        refused = "nobody approved this action"
    elif adapter is None:
        refused = "MITIGATION_MODE=real has no adapter; nothing was executed"
    else:
        refused = refusal(action, settings)

    with (session_factory or SessionLocal)() as db:
        if refused is None:
            assert adapter is not None
            done = db.scalars(select(Action).where(  # this step may run again if the process died right after the commit
                Action.investigation_id == investigation_id, Action.type == action.type, Action.target == action.target,
                Action.success.is_(True))).first()
            detail = done.detail if done else adapter.execute(db, action, investigation_id=investigation_id, reason=_reason(state))
        else:
            done, detail = None, refused
        if done is None:
            db.add(Action(investigation_id=investigation_id, type=action.type, target=action.target, mode=settings.MITIGATION_MODE,
                          executed_by=executed_by or "bouncer", success=refused is None, detail=detail))
        db.commit()  # the effect and its record together
    if refused is None:
        containment_changed()  # the replay honours it from the next event on

    result = ActionResult(status="executed" if refused is None else "refused", detail=detail or "", mode=settings.MITIGATION_MODE,
                          executed_by=executed_by or "bouncer")
    log.info("%s %s %s: %s", result.status, action.type, action.target, result.detail)
    out: dict[str, Any] = {
        "action": {**action.model_dump(mode="json"), "result": result.model_dump(mode="json")},
        "audit": [*audit, _audit(f"action_{result.status}", {"type": action.type, "target": action.target, **result.model_dump(mode="json")})],
    }
    return out if refused is None else {**out, "decision": "human"}


def after_bouncer(state: IncidentState) -> Literal["human_review", "end"]:
    """Done -> end. Refused -> a person, every time. Nothing to do -> a person, unless one just approved it like that."""
    action = state.get("action")
    if action:
        return "end" if (action.get("result") or {}).get("status") == "executed" else "human_review"
    return "end" if (state.get("review") or {}).get("decision") == "approve" else "human_review"
