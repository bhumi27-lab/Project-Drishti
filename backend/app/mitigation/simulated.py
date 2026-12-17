"""The default (and only) adapter: writes down what would be blocked. Touches nothing real.

The replayer reads these rows and drops the events a real block would have stopped.
"""

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.db.investigation_models import BlockedIp, IsolatedHost, KilledProcess
from app.mitigation.base import MitigationAdapter
from app.schemas.action import MitigationMode, PlannedAction


class SimulatedAdapter(MitigationAdapter):
    mode: MitigationMode = "simulated"

    def execute(self, db: Session, action: PlannedAction, *, investigation_id: uuid.UUID, reason: str) -> str:
        origin = {"reason": reason, "investigation_id": investigation_id}
        if action.type == "block_ip":
            stmt = insert(BlockedIp).values(ip=action.ip, **origin)
            # blocked before: make the block count again, also if it had expired
            db.execute(stmt.on_conflict_do_update(
                index_elements=["ip"],
                set_={"reason": stmt.excluded.reason, "investigation_id": stmt.excluded.investigation_id,
                      "created_at": func.now(), "expires_at": None},
                where=BlockedIp.expires_at <= datetime.now(UTC),
            ))
            return f"simulated: {action.ip} is on the blocklist"
        if action.type == "kill_process":
            db.execute(insert(KilledProcess).values(
                id=uuid.uuid4(), host=action.host, process_guid=action.process_guid, image=action.image, **origin,
            ).on_conflict_do_nothing(constraint="uq_killed_processes_host_guid"))
            return f"simulated: {action.image or action.process_guid} on {action.host} is marked as killed"
        db.execute(insert(IsolatedHost).values(id=uuid.uuid4(), host=action.host, **origin).on_conflict_do_nothing(
            index_elements=["host"], index_where=text("released_at IS NULL")))
        return f"simulated: {action.host} is isolated"
