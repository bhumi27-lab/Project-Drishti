"""API shapes for /alerts (docs/PROJECT_PLAN.md 7.5)."""

from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel

from app.db.live_models import Alert

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["new", "investigating", "closed"]


class AlertOut(BaseModel):
    id: UUID
    created_at: AwareDatetime
    host: str
    rule_title: str
    rule_file: str | None
    technique_id: str | None
    technique_name: str | None
    severity: Severity
    detection: Literal["sigma", "fallback"]  # "fallback" = a stand-in check, the Sigma rule cannot load yet
    anomaly_score: float | None  # Tier 2; null until the Isolation Forest exists
    status: AlertStatus
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    event_ids: list[UUID]  # the logs behind this alert
    hit_count: int
    scenario: str | None

    @classmethod
    def from_record(cls, rec: Alert) -> "AlertOut":
        return cls(
            id=rec.id,
            created_at=rec.created_at,
            host=rec.host,
            rule_title=rec.rule_title,
            rule_file=rec.rule_file,
            technique_id=rec.technique_id,
            technique_name=rec.technique_name,
            severity=rec.severity,  # type: ignore[arg-type]
            detection=rec.detection,  # type: ignore[arg-type]
            anomaly_score=rec.anomaly_score,
            status=rec.status,  # type: ignore[arg-type]
            first_seen=rec.first_seen,
            last_seen=rec.last_seen,
            event_ids=[UUID(i) for i in rec.event_ids],
            hit_count=rec.hit_count,
            scenario=rec.scenario,
        )
