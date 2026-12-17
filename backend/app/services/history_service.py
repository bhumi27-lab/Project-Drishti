"""The gate's history signal: what analysts decided about earlier incidents on the same host."""

import uuid
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.investigation_models import Investigation
from app.db.live_models import Alert

HISTORY_DAYS = 30


class HostHistory(BaseModel):
    confirmed: int  # approved by an analyst: it was a threat
    cleared: int  # rejected by an analyst: it was not

    @property
    def score(self) -> float | None:
        """Share of confirmed threats, pulled towards 0.5 while there are few (one confirmed = 0.67). None = no history."""
        total = self.confirmed + self.cleared
        return (self.confirmed + 1) / (total + 2) if total else None


def host_history(db: Session, host: str, exclude: uuid.UUID | None = None) -> HostHistory:
    """Reviewed incidents on this host in the last ``HISTORY_DAYS`` days.

    Only people's decisions count. Counting the gate's own auto / dismiss decisions would
    let it confirm itself: one wrong auto-block would make the next one more likely.
    """
    stmt = (
        select(Investigation.status, func.count())
        .join(Alert, Alert.id == Investigation.alert_id)
        .where(
            func.lower(Alert.host) == host.lower(),
            Investigation.status.in_(("approved", "rejected")),
            Investigation.closed_at >= datetime.now(UTC) - timedelta(days=HISTORY_DAYS),
        )
        .group_by(Investigation.status)
    )
    if exclude is not None:
        stmt = stmt.where(Investigation.id != exclude)
    counts = {status: n for status, n in db.execute(stmt).all()}
    return HostHistory(confirmed=counts.get("approved", 0), cleared=counts.get("rejected", 0))
