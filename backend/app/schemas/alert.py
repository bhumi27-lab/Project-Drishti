"""API shapes for /alerts (docs/PROJECT_PLAN.md 7.5)."""

from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel

from app.db.live_models import Alert

Severity = Literal["low", "medium", "high", "critical"]
# "awaiting_approval" is never stored: it is what "investigating" reads as while the incident waits for a person.
AlertStatus = Literal["new", "investigating", "awaiting_approval", "closed"]


class RuleHitOut(BaseModel):
    """One rule that fed an alert."""

    rule_id: str | None  # Sigma rule UUID; None for a fallback check
    rule_file: str | None  # e.g. "t1003_lsass_comsvcs.yml"; None for a fallback check
    title: str
    level: str  # the rule's level: low / medium / high / critical
    status: str | None = None  # the Sigma rule's status, e.g. "test" or "deprecated"; None if unknown (fallback checks, older alerts)
    detection: Literal["sigma", "fallback"]
    techniques: list[str]  # ATT&CK technique ids from the rule's tags, in the rule's order
    tactics: list[str]
    hits: int  # events this rule matched for the alert


class AlertOut(BaseModel):
    id: UUID
    created_at: AwareDatetime
    host: str
    correlation_key: str  # hits merge on (host, this): the parent ATT&CK technique, or "rule:<file>"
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
    rule_hits: list[RuleHitOut]  # every rule that fed this alert
    mitre_hints: list[str]  # technique ids those rules point at (a hint for the Detective, not a verdict)
    incident_id: UUID | None = None  # its investigation, once one is open

    @classmethod
    def from_record(cls, rec: Alert, incident_id: UUID | None = None, awaiting_approval: bool = False) -> "AlertOut":
        return cls(
            id=rec.id,
            created_at=rec.created_at,
            host=rec.host,
            correlation_key=rec.correlation_key,
            rule_title=rec.rule_title,
            rule_file=rec.rule_file,
            technique_id=rec.technique_id,
            technique_name=rec.technique_name,
            severity=rec.severity,  # type: ignore[arg-type]
            detection=rec.detection,  # type: ignore[arg-type]
            anomaly_score=rec.anomaly_score,
            status="awaiting_approval" if awaiting_approval else rec.status,  # type: ignore[arg-type]
            first_seen=rec.first_seen,
            last_seen=rec.last_seen,
            event_ids=[UUID(i) for i in rec.event_ids],
            hit_count=rec.hit_count,
            scenario=rec.scenario,
            rule_hits=[RuleHitOut.model_validate(h) for h in rec.rule_hits],
            mitre_hints=list(rec.mitre_hints),
            incident_id=incident_id,
        )


class SigmaHint(BaseModel):
    """What Watcher Tier 1 saw, handed to the Detective (IncidentState.sigma_hint).

    A hint to confirm or reject against the evidence and MITRE retrieval, never a verdict.
    """

    alert_id: UUID
    host: str
    severity: Severity
    techniques: list[str]  # = the alert's mitre_hints
    rules: list[RuleHitOut]
    detection: Literal["sigma", "fallback", "mixed"]  # "fallback" = only stand-in checks fired
    verified: Literal[False] = False

    @classmethod
    def from_alert(cls, alert: AlertOut) -> "SigmaHint":
        kinds = {r.detection for r in alert.rule_hits} or {alert.detection}
        return cls(
            alert_id=alert.id,
            host=alert.host,
            severity=alert.severity,
            techniques=alert.mitre_hints,
            rules=alert.rule_hits,
            detection=kinds.pop() if len(kinds) == 1 else "mixed",
        )
