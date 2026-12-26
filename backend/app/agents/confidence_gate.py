"""Confidence Gate (DECIDE): combine the evidence into one score and route the incident.

confidence = sum of weight * signal, over four signals of 0-1 that all mean "this looks like a threat":

- anomaly: the stronger of the Sigma rule level and the Isolation Forest score
- mitre:   the best similarity between the events and an ATT&CK technique
- llm:     the Detective's confidence that it is malicious (a benign verdict counts as 1 - confidence)
- history: what analysts decided about this host before

Three rules adapt it to the incident (Phase I review):
a) an unavailable signal's weight is shared among the others in proportion to their weights;
b) two signals more than 0.5 apart send it to a person, whatever the total;
c) the weights depend on what raised the alert (``profile_of``).

Fail-safe: acting alone needs all the core evidence (a detection signal, MITRE matches and
a valid verdict). With any of it missing a person decides. Rule a still fills in the score
they see, but losing evidence can never raise it into an automatic action.

>= threshold and malicious -> auto; < dismiss threshold and benign -> dismiss; everything
else -> a person. Thresholds, weights and level scores come from the settings.
``score`` is pure; ``decide`` is the graph node around it.
"""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from app.core.config import Settings
from app.mitigation.planner import plan_action
from app.orchestration.state import IncidentState
from app.schemas.gate import CORE_SIGNALS, SIGNALS, Disagreement, GateBreakdown, GateWeights, ProfileName, Signal, SignalName
from app.services.history_service import HostHistory, host_history
from app.services.runtime_settings import current_settings

if TYPE_CHECKING:
    from sqlalchemy.orm import Session, sessionmaker

Reading = tuple[float | None, str]  # a signal's value (None = unavailable) and where it came from

PRECISE_LEVELS = {"high", "critical"}
RETIRED_STATUSES = {"deprecated", "unsupported"}


def _audit(event: str, details: dict[str, Any]) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "actor": "gate", "event": event, "details": details}


# --- the four signals -------------------------------------------------------------------------------


def anomaly_signal(alert: dict[str, Any], settings: Settings) -> Reading:
    """The stronger of the rule level and the Isolation Forest score, over whichever exist. The detail names both."""
    levels = settings.GATE_SIGMA_LEVELS.model_dump()
    rules = [(levels[h["level"]], f"{h['detection']} rule, level {h['level']}")
             for h in alert.get("rule_hits") or [] if h.get("level") in levels]
    rule = max(rules, key=lambda r: r[0]) if rules else None
    forest = None if alert.get("anomaly_score") is None else float(alert["anomaly_score"])
    values = [v for v in (rule and rule[0], forest) if v is not None]
    if not values:
        return None, "no rule level and no Isolation Forest score"
    rule_part = f"{rule[1]} = {rule[0]:.2f}" if rule else "no rule level"
    forest_part = "no IF score" if forest is None else f"IF score = {forest:.2f}"
    return max(values), f"{rule_part}; {forest_part}"


def mitre_signal(matches: list[dict[str, Any]]) -> Reading:
    if not matches:
        return None, "no MITRE matches"
    best = max(matches, key=lambda m: m["similarity"])
    return float(best["similarity"]), f"best match {best['technique_id']}"


def llm_signal(verdict: dict[str, Any]) -> Reading:
    """The model's confidence is in its verdict, so a sure "benign" is strong evidence against a threat."""
    confidence, malicious = verdict.get("confidence"), verdict.get("is_malicious")
    if confidence is None or malicious is None:
        return None, "no verdict"
    if malicious:
        return float(confidence), f"malicious, confidence {confidence:.2f}"
    return 1.0 - float(confidence), f"benign, confidence {confidence:.2f}"


def history_signal(history: HostHistory) -> Reading:
    if history.score is None:
        return None, "no reviewed incident on this host yet"
    return history.score, f"{history.confirmed} confirmed, {history.cleared} cleared by analysts"


# --- the three dynamic rules -------------------------------------------------------------------------


def profile_of(alert: dict[str, Any]) -> ProfileName:
    """Rule c: which weights fit what the Watcher reported.

    A fallback check is a rule of ours but not a vetted Sigma rule, so it gets neither
    special profile. A rule whose status is unknown is not called precise.
    """
    hits = alert.get("rule_hits") or []
    if any(h.get("detection") == "sigma" and h.get("level") in PRECISE_LEVELS
           and h.get("status") and h["status"] not in RETIRED_STATUSES for h in hits):
        return "sigma_precise"
    if not hits and alert.get("anomaly_score") is not None:
        return "iforest_only"
    return "default"


def profile_weights(profile: ProfileName, settings: Settings) -> GateWeights:
    return {"default": settings.GATE_WEIGHTS_DEFAULT, "sigma_precise": settings.GATE_WEIGHTS_SIGMA_PRECISE,
            "iforest_only": settings.GATE_WEIGHTS_IFOREST_ONLY}[profile]


def weights_used(weights: GateWeights, available: set[SignalName]) -> dict[SignalName, float]:
    """Rule a: the available signals share all the weight, in proportion. All zero if they carry none."""
    total = sum(getattr(weights, n) for n in available)
    return {n: getattr(weights, n) / total if n in available and total > 0 else 0.0 for n in SIGNALS}


def disagreement_of(values: dict[SignalName, float], limit: float) -> Disagreement | None:
    """Rule b: the widest gap between two available signals, whatever their weights."""
    if len(values) < 2:
        return None
    high, low = max(values, key=lambda n: values[n]), min(values, key=lambda n: values[n])
    gap = round(values[high] - values[low], 4)  # 0.85 - 0.35 is 0.5, not 0.50000000000001
    return Disagreement(high=high, low=low, gap=gap, limit=limit, flagged=gap > limit)


# --- score and route ---------------------------------------------------------------------------------


def route(confidence: float | None, is_malicious: bool | None, disagreement: Disagreement | None,
          missing_core: list[SignalName], settings: Settings) -> tuple[Literal["auto", "human", "dismiss"], str]:
    """The decision and why, in one line. ``confidence`` None = no available signal carries any weight."""
    high, low = settings.CONFIDENCE_THRESHOLD, settings.DISMISS_THRESHOLD
    if is_malicious is None:
        return "human", "the Detective gave no verdict"
    if missing_core:
        return "human", f"core evidence is missing ({', '.join(missing_core)}), so the gate does not decide alone"
    if confidence is None:
        return "human", "no available signal carries any weight"
    if disagreement and disagreement.flagged:
        d = disagreement
        return "human", f"the signals disagree: {d.high} is {d.gap:.2f} above {d.low} (limit {d.limit:.2f}), so the {confidence:.2f} is not trusted"
    if confidence >= high:
        if is_malicious:
            return "auto", f"malicious and {confidence:.2f} reaches the {high:.2f} threshold"
        return "human", f"{confidence:.2f} reaches the {high:.2f} threshold but the Detective says benign"
    if confidence < low:
        if not is_malicious:
            return "dismiss", f"benign and {confidence:.2f} is below {low:.2f}"
        return "human", f"{confidence:.2f} is below {low:.2f} but the Detective says malicious"
    return "human", f"{confidence:.2f} is between {low:.2f} and {high:.2f}"


def score(state: IncidentState, history: HostHistory, settings: Settings) -> GateBreakdown:
    """The whole calculation. No database, no clock: the same input always gives the same breakdown."""
    alert = state.get("alert") or {}
    verdict = state.get("llm_verdict") or {}
    readings: dict[SignalName, Reading] = {
        "anomaly": anomaly_signal(alert, settings),
        "mitre": mitre_signal(state.get("mitre_matches") or []),
        "llm": llm_signal(verdict),
        "history": history_signal(history),
    }
    values = {name: value for name, (value, _) in readings.items() if value is not None}
    profile = profile_of(alert)
    weights = profile_weights(profile, settings)
    used = weights_used(weights, set(values))
    disagreement = disagreement_of(values, settings.GATE_MAX_DISAGREEMENT)
    missing_core = [n for n in CORE_SIGNALS if n not in values]
    signals = {
        name: Signal(value=None if value is None else round(value, 4), weight=round(used[name], 4),
                     contribution=round(used[name] * (value or 0.0), 4), detail=detail)
        for name, (value, detail) in readings.items()
    }
    # Rounded before it is compared, so what the analyst reads is what was decided on (0.7999999 is 0.80).
    confidence = round(min(1.0, sum(used[n] * v for n, v in values.items())), 4)
    decision, reason = route(confidence if any(used.values()) else None, verdict.get("is_malicious"),
                             disagreement, missing_core, settings)
    return GateBreakdown(
        signals=signals,
        profile=profile,
        profile_weights=weights,
        disagreement=disagreement,
        missing_core=missing_core,
        confidence=confidence,
        threshold=settings.CONFIDENCE_THRESHOLD,
        dismiss_threshold=settings.DISMISS_THRESHOLD,
        is_malicious=verdict.get("is_malicious"),
        decision=decision,
        reason=reason,
    )


# --- graph nodes ------------------------------------------------------------------------------------


def decide(state: IncidentState, session_factory: "sessionmaker[Session] | None" = None,
           settings: Settings | None = None) -> dict[str, Any]:
    """Graph node: set confidence, confidence_breakdown and decision, and work out the action's target."""
    from app.db.session import SessionLocal

    host = (state.get("alert") or {}).get("host")
    with (session_factory or SessionLocal)() as db:
        history = host_history(db, host, exclude=uuid.UUID(state["incident_id"])) if host else HostHistory(confirmed=0, cleared=0)
        action, why = plan_action(state, db)
    result = score(state, history, settings or current_settings())  # the dashboard's threshold
    breakdown = result.model_dump(mode="json")
    return {
        "confidence": result.confidence,
        "confidence_breakdown": breakdown,
        "decision": result.decision,
        "action": action.model_dump(mode="json") if action else None,
        "audit": [*state.get("audit", []), _audit("gate_decision", breakdown),
                  _audit("action_planned" if action else "no_action_planned",
                         {"type": action.type if action else None, "target": action.target if action else None, "why": why})],
    }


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
