"""Mitigation adapter interface: how an approved action takes effect."""

import uuid
from abc import ABC, abstractmethod

from sqlalchemy.orm import Session

from app.schemas.action import MitigationMode, PlannedAction


class MitigationAdapter(ABC):
    mode: MitigationMode

    @abstractmethod
    def execute(self, db: Session, action: PlannedAction, *, investigation_id: uuid.UUID, reason: str) -> str:
        """Apply the action inside the caller's transaction and say in one line what was done.

        Only the Bouncer calls this, after the allowlist guard. Doing it twice must be harmless.
        """
