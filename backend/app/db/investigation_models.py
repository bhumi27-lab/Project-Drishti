"""Investigation tables (docs/PROJECT_PLAN.md 7.1): what the pipeline did about an alert.

An *investigation* is what the plan, the API and the UI call an incident. The table is
not called ``incidents`` because the scan engine already has one (``models.Incident``:
one matched event group), and child rows use ``investigation_id`` because
``incidents.incident_id`` already means something else there. See docs/decisions.md.

The paused graph itself lives in the LangGraph checkpoint tables, which the library
creates and migrates (``orchestration/checkpointer.py``), not Alembic.
"""

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, Integer, CheckConstraint, DateTime, Float, ForeignKey, Identity, Index, String, Text, UniqueConstraint, Uuid, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _id() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _now() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


def _owner() -> Mapped[uuid.UUID]:
    """Part of one investigation: goes away with it."""
    return mapped_column(Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True)


def _origin() -> Mapped[uuid.UUID | None]:
    """Caused by an investigation, but outlives it (the audit trail, a block still in force)."""
    return mapped_column(Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True, index=True)


class Investigation(Base):
    """One alert's way through the pipeline. ``id`` is also ``IncidentState.incident_id`` and the graph's thread id."""

    __tablename__ = "investigations"
    __table_args__ = (
        UniqueConstraint("alert_id", name="uq_investigations_alert"),
        CheckConstraint("stage IN ('watcher', 'detective', 'gate', 'bouncer', 'human', 'closed')", name="ck_investigations_stage"),
        CheckConstraint("decision IN ('auto', 'human', 'dismiss')", name="ck_investigations_decision"),
        CheckConstraint(
            "status IN ('open', 'blocked', 'approved', 'rejected', 'escalated', 'dismissed')", name="ck_investigations_status"
        ),
        Index("ix_investigations_stage_created_at", "stage", "created_at"),
    )

    id: Mapped[uuid.UUID] = _id()
    alert_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    state: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))  # last IncidentState, for reading
    stage: Mapped[str] = mapped_column(String(20), nullable=False, default="watcher")
    technique_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    technique_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_breakdown: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    decision: Mapped[str | None] = mapped_column(String(10), nullable=True)  # the gate's route, kept when a human overrules it
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(50), nullable=False)
    proposed_action: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ContextRequest(Base):
    """One time the Detective asked the Watcher for more."""

    __tablename__ = "context_requests"

    id: Mapped[uuid.UUID] = _id()
    investigation_id: Mapped[uuid.UUID] = _owner()
    requested_by: Mapped[str] = mapped_column(String(50), nullable=False)
    query: Mapped[dict] = mapped_column(JSONB, nullable=False)
    result_summary: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _now()


class Action(Base):
    """One mitigation attempt, refused ones included (``success`` false, ``detail`` says why)."""

    __tablename__ = "actions"
    __table_args__ = (
        CheckConstraint("type IN ('block_ip', 'kill_process', 'isolate_host')", name="ck_actions_type"),
        CheckConstraint("mode IN ('simulated', 'real')", name="ck_actions_mode"),
        CheckConstraint("executed_by IN ('bouncer', 'analyst')", name="ck_actions_executed_by"),
    )

    id: Mapped[uuid.UUID] = _id()
    investigation_id: Mapped[uuid.UUID] = _owner()
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)  # IP, host, or host + ProcessGuid
    mode: Mapped[str] = mapped_column(String(10), nullable=False)
    executed_by: Mapped[str] = mapped_column(String(10), nullable=False)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = _now()


class Approval(Base):
    """One analyst decision on a paused investigation."""

    __tablename__ = "approvals"
    __table_args__ = (CheckConstraint("decision IN ('approve', 'confirm', 'reject', 'escalate')", name="ck_approvals_decision"),)

    id: Mapped[uuid.UUID] = _id()
    investigation_id: Mapped[uuid.UUID] = _owner()
    analyst: Mapped[str] = mapped_column(String(255), nullable=False)
    decision: Mapped[str] = mapped_column(String(10), nullable=False)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = _now()


class AuditLog(Base):
    """Append-only: who did what, when, on what input, with what result. ``id`` gives the order."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("uq_audit_log_investigation_seq", "investigation_id", "seq", unique=True),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    investigation_id: Mapped[uuid.UUID | None] = _origin()
    seq: Mapped[int | None] = mapped_column(Integer, nullable=True)  # position in the incident's own trail; None outside a graph
    actor: Mapped[str] = mapped_column(String(255), nullable=False)  # watcher, detective, gate, bouncer, or the analyst
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    input_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    result: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    created_at: Mapped[datetime] = _now()


class BlockedIp(Base):
    __tablename__ = "blocklist"

    ip: Mapped[str] = mapped_column(String(64), primary_key=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    investigation_id: Mapped[uuid.UUID | None] = _origin()
    created_at: Mapped[datetime] = _now()
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # null = until removed


class IsolatedHost(Base):
    __tablename__ = "isolated_hosts"
    __table_args__ = (
        # One isolation in force per host; released ones stay as history.
        Index("uq_isolated_hosts_active", "host", unique=True, postgresql_where=text("released_at IS NULL")),
    )

    id: Mapped[uuid.UUID] = _id()
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    investigation_id: Mapped[uuid.UUID | None] = _origin()
    created_at: Mapped[datetime] = _now()
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class KilledProcess(Base):
    """A process (by Sysmon ProcessGuid) the replayer treats as dead, with its children."""

    __tablename__ = "killed_processes"
    __table_args__ = (UniqueConstraint("host", "process_guid", name="uq_killed_processes_host_guid"),)

    id: Mapped[uuid.UUID] = _id()
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    process_guid: Mapped[str] = mapped_column(String(40), nullable=False)
    image: Mapped[str | None] = mapped_column(Text, nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    investigation_id: Mapped[uuid.UUID | None] = _origin()
    created_at: Mapped[datetime] = _now()
