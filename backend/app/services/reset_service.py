"""Reset demo data: empty the pipeline's tables so a demo starts clean. Simulated mode only.

Deleted: logs, alerts, investigations (with their context requests, actions and approvals),
the graph's checkpoints and every simulated block. Kept: the audit log, which gets an entry
for the reset (older entries lose their link to the deleted investigation), and the scan
engine's tables.

``DELETE``, not ``TRUNCATE``: a cascading truncate would empty the audit log too.
"""

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.db.investigation_models import Action, Approval, BlockedIp, ContextRequest, Investigation, IsolatedHost, KilledProcess
from app.db.live_models import Alert, Log
from app.schemas.demo import ResetOut
from app.services.audit_service import record
from app.services.containment_service import containment_changed
from app.services.incident_service import lock_key
from app.services.runtime_settings import current_settings

CHECKPOINT_TABLES = ("checkpoints", "checkpoint_blobs", "checkpoint_writes")  # LangGraph's own; not its migrations table


class ResetRefused(Exception):
    """Nothing was deleted: not in simulated mode, or an investigation is running."""


def check_reset_allowed() -> None:
    if current_settings().MITIGATION_MODE != "simulated":
        raise ResetRefused("demo data can only be reset while mitigation is simulated")


def reset_demo_data(session_factory: "sessionmaker[Session]", actor: str = "operator", via: str = "Settings") -> ResetOut:
    """Delete it all in one transaction, or nothing. ``ResetRefused`` if not allowed now."""
    check_reset_allowed()
    with session_factory() as db:
        # The lock a worker or an analyst holds while an investigation runs. Held here until the commit.
        for incident_id in db.scalars(select(Investigation.id).where(Investigation.closed_at.is_(None))).all():
            if not db.scalar(text("SELECT pg_try_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": lock_key(incident_id)}):
                raise ResetRefused("an investigation is running; try again when it has finished")

        def empty(model: type) -> int:
            return db.execute(delete(model)).rowcount

        actions, approvals = empty(Action), empty(Approval)
        empty(ContextRequest)
        containment = empty(BlockedIp) + empty(IsolatedHost) + empty(KilledProcess)
        investigations = empty(Investigation)
        out = ResetOut(logs=empty(Log), alerts=empty(Alert), investigations=investigations, actions=actions,
                       approvals=approvals, containment=containment)
        for table in CHECKPOINT_TABLES:
            if db.scalar(text("SELECT to_regclass(:t)"), {"t": table}) is not None:  # created on first use
                db.execute(text(f"DELETE FROM {table}"))
        counts = out.model_dump()
        record(db, actor, "demo_data_reset", input_summary=f"reset from {via}",
               result=", ".join(f"{n} {name}" for name, n in counts.items()), details=counts)
        db.commit()
    containment_changed()
    return out
