"""Append-only audit trail for every agent decision.

The agents add entries to ``IncidentState.audit`` as they work (``at``, ``actor``,
``event``, ``details``); after every graph step ``record_trail`` copies the new ones to
``audit_log`` with a one-line input summary and result, so the database answers "who
did what, when, on what, with what outcome" without reading JSON. Entries that happen
outside a graph (queued, containment released) go in with ``record``.
"""

import json
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db.investigation_models import AuditLog, ContextRequest

MAX_TEXT = 500
Summary = tuple[str | None, str | None]  # (input summary, result)


def _cut(value: Any) -> str | None:
    if value is None or value == "":
        return None
    text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "…"


def _num(value: Any) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def _gate(d: dict[str, Any]) -> Summary:
    signals = d.get("signals") or {}
    inputs = ", ".join(f"{n} {_num((s or {}).get('value'))}" for n, s in signals.items())
    return f"{inputs}; profile {d.get('profile')}", f"{_num(d.get('confidence'))} -> {d.get('decision')}: {d.get('reason')}"


def _verdict(d: dict[str, Any]) -> Summary:
    verdict = f"{d.get('technique_id') or 'no technique'}, {'malicious' if d.get('is_malicious') else 'benign'}, confidence {_num(d.get('confidence'))}"
    return f"{d.get('provider')}/{d.get('model')}, attempt {d.get('attempt')}", f"{verdict} -> {d.get('route')}"


def _reviewed(d: dict[str, Any]) -> Summary:
    if d.get("decision") != "confirm":
        return d.get("decision"), d.get("comment")
    note = "verdict confirmed, no action taken"
    return "approve, no action", f"{note}: {d['comment']}" if d.get("comment") else note


SUMMARIES: dict[str, Callable[[dict[str, Any]], Summary]] = {
    "alert_opened": lambda d: (f"alert {d.get('alert_id')} on {d.get('host')}: {d.get('rule_title')} ({d.get('severity')}, {d.get('hits')} hits)",
                               f"{d.get('events')} events and {d.get('chains')} process chains loaded"),
    "mitre_retrieved": lambda d: (d.get("query"), "hinted " + (", ".join(f"{t} {_num(s)}" for t, s in d.get("hinted") or []) or "none")
                                  + "; semantic " + (", ".join(f"{t} {_num(s)}" for t, s in d.get("semantic") or []) or "none")),
    "retrieval_failed": lambda d: (None, d.get("error")),
    "retrieval_skipped": lambda d: (None, d.get("reason")),
    "verdict": _verdict,
    "invalid_output": lambda d: (f"{d.get('provider')}/{d.get('model')}, attempt {d.get('attempt')}", d.get("error")),
    "llm_unavailable": lambda d: (f"{d.get('provider')}/{d.get('model')}", d.get("error")),
    "llm_failed": lambda d: (f"{d.get('provider')}/{d.get('model')}", d.get("error")),
    "routed_to_human": lambda d: (None, d.get("reason")),
    "context_fetched": lambda d: (d.get("query"), d.get("summary")),
    "context_invalid": lambda d: (d.get("query"), d.get("error")),
    "context_refused": lambda d: (d.get("query"), d.get("reason")),
    "gate_decision": _gate,
    "action_planned": lambda d: (f"suggested {d.get('type')}", f"target {d.get('target')} ({d.get('why')})"),
    "no_action_planned": lambda d: (None, d.get("why")),
    "action_executed": lambda d: (f"{d.get('type')} {d.get('target')} ({d.get('mode')}, by {d.get('executed_by')})", d.get("detail")),
    "action_refused": lambda d: (f"{d.get('type')} {d.get('target')} ({d.get('mode')}, by {d.get('executed_by')})", "refused: " + str(d.get("detail"))),
    "no_action": lambda d: (None, d.get("reason")),
    "dismissed": lambda d: (f"confidence {_num(d.get('confidence'))}", d.get("reason")),
    "awaiting_review": lambda d: (d.get("reason"), "waiting for an analyst"),
    "reviewed": _reviewed,
    "run_failed": lambda d: (None, d.get("reason")),
}


def summarise(event: str, details: dict[str, Any]) -> Summary:
    """(input summary, result) of one audit entry, for people. Unknown events keep their raw details."""
    try:
        inp, result = SUMMARIES[event](details) if event in SUMMARIES else (None, details)
    except Exception:  # a summary must never lose the entry
        inp, result = None, details
    return _cut(inp), _cut(result)


def record_trail(db: Session, investigation_id: uuid.UUID, trail: list[dict[str, Any]]) -> int:
    """Write the entries of ``trail`` not yet in ``audit_log`` (by position). Returns how many were new. The caller commits.

    A context request that is new here also becomes a ``context_requests`` row.
    """
    new = 0
    for seq, entry in enumerate(trail):
        event, details = str(entry.get("event")), entry.get("details") or {}
        inp, result = summarise(event, details)
        inserted = db.execute(
            insert(AuditLog)
            .values(investigation_id=investigation_id, seq=seq, actor=str(entry.get("actor") or "unknown")[:255], event=event[:64],
                    input_summary=inp, result=result, details=details, created_at=datetime.fromisoformat(entry["at"]))
            .on_conflict_do_nothing(index_elements=["investigation_id", "seq"])
            .returning(AuditLog.id)
        ).scalar()
        if inserted is None:
            continue
        new += 1
        if event in ("context_fetched", "context_invalid", "context_refused"):
            db.add(ContextRequest(investigation_id=investigation_id, requested_by="detective", query=details.get("query") or {},
                                  result_summary=result or "", created_at=datetime.fromisoformat(entry["at"])))
    return new


def record(db: Session, actor: str, event: str, *, investigation_id: uuid.UUID | None = None,
           input_summary: str | None = None, result: str | None = None, details: dict[str, Any] | None = None) -> None:
    """One entry from outside a graph. The caller commits."""
    db.add(AuditLog(investigation_id=investigation_id, actor=actor, event=event, input_summary=_cut(input_summary),
                    result=_cut(result), details=details or {}))
