"""Confidence Gate (DECIDE): combine the evidence into one score and route the incident.

confidence = sum of weight * signal, over four signals of 0-1 that all mean "this looks like a threat":

- anomaly: the stronger of the Sigma rule level and the Isolation Forest score
- mitre:   the best similarity between the events and an ATT&CK technique
- llm:     the Detective's confidence that it is malicious (a benign verdict counts as 1 - confidence)
- history: what analysts decided about this host before

>= threshold and malicious -> auto; < dismiss threshold and benign -> dismiss; everything
else -> a person. Thresholds, weights and level scores come from the settings.
``score`` is pure; ``decide`` is the graph node around it.
"""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from app.core.config import Settings, get_settings
from app.orchestration.state import IncidentState
from app.schemas.gate import SIGNALS, GateBreakdown, GateWeights, Signal, SignalName
from app.services.history_service import HostHistory, host_history

if TYPE_CHECKING:
    from sqlalchemy.orm import Session, sessionmaker

Reading = tuple[float | None, str]  # a signal's value (None = unavailable) and where it came from


def _audit(event: str, details: dict[str, Any]) -> dict[str, Any]:
    return {"at": datetime.now(UTC).isoformat(), "actor": "gate", "event": event, "details": details}


# --- the four signals -------------------------------------------------------------------------------


def anomaly_signal(alert: dict[str, Any], settings: Settings) -> Reading:
    """The stronger of the rule level and the Isolation Forest score, over whichever exist."""
    levels = settings.GATE_SIGMA_LEVELS.model_dump()
    found = [(levels[h["level"]], f"{h['detection']} rule, level {h['level']}")
             for h in alert.get("rule_hits") or [] if h.get("level") in levels]
    if alert.get("anomaly_score") is not None:
        found.append((float(alert["anomaly_score"]), "Isolation Forest"))
    if not found:
        return None, "no rule level and no Isolation Forest score"
    return max(found, key=lambda f: f[0])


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


# --- score and route ---------------------------------------------------------------------------------


def route(confidence: float, is_malicious: bool | None, settings: Settings) -> tuple[Literal["auto", "human", "dismiss"], str]:
    """The decision and why, in one line."""
    high, low = settings.CONFIDENCE_THRESHOLD, settings.DISMISS_THRESHOLD
    if is_malicious is None:
        return "human", "the Detective gave no verdict"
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
    verdict = state.get("llm_verdict") or {}
    readings: dict[SignalName, Reading] = {
        "anomaly": anomaly_signal(state.get("alert") or {}, settings),
        "mitre": mitre_signal(state.get("mitre_matches") or []),
        "llm": llm_signal(verdict),
        "history": history_signal(history),
    }
    profile, weights = "default", settings.GATE_WEIGHTS_DEFAULT
    used = _weights_used(weights, readings)
    signals = {
        name: Signal(value=None if value is None else round(value, 4), weight=used[name],
                     contribution=round(used[name] * (value or 0.0), 4), detail=detail)
        for name, (value, detail) in readings.items()
    }
    # Rounded before it is compared, so what the analyst reads is what was decided on (0.7999999 is 0.80).
    confidence = round(min(1.0, sum(used[n] * (readings[n][0] or 0.0) for n in SIGNALS)), 4)
    decision, reason = route(confidence, verdict.get("is_malicious"), settings)
    return GateBreakdown(
        signals=signals,
        profile=profile,
        profile_weights=weights,
        confidence=confidence,
        threshold=settings.CONFIDENCE_THRESHOLD,
        dismiss_threshold=settings.DISMISS_THRESHOLD,
        is_malicious=verdict.get("is_malicious"),
        decision=decision,
        reason=reason,
    )


def _weights_used(weights: GateWeights, readings: dict[SignalName, Reading]) -> dict[SignalName, float]:
    """The weight each signal gets for this incident."""
    # TODO (Phase 6 item 3a): share an unavailable signal's weight out. Until then it simply counts as 0,
    # which can only lower the confidence.
    return {name: getattr(weights, name) for name in readings}


# --- graph nodes ------------------------------------------------------------------------------------


def decide(state: IncidentState, session_factory: "sessionmaker[Session] | None" = None,
           settings: Settings | None = None) -> dict[str, Any]:
    """Graph node: set confidence, confidence_breakdown and decision."""
    from app.db.session import SessionLocal

    host = (state.get("alert") or {}).get("host")
    history = HostHistory(confirmed=0, cleared=0)
    if host:
        with (session_factory or SessionLocal)() as db:
            history = host_history(db, host, exclude=uuid.UUID(state["incident_id"]))
    result = score(state, history, settings or get_settings())
    breakdown = result.model_dump(mode="json")
    return {
        "confidence": result.confidence,
        "confidence_breakdown": breakdown,
        "decision": result.decision,
        "audit": [*state.get("audit", []), _audit("gate_decision", breakdown)],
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
