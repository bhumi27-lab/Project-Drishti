"""Live-pipeline tables: ``logs`` and ``alerts`` (docs/PROJECT_PLAN.md 7.1).

Kept apart from ``models.py`` (the scan-engine tables) so the two sets can change
independently. ``app/db/__init__.py`` imports this module, so these tables are
always part of ``Base.metadata`` (Alembic autogenerate sees them).
"""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String, Text, Uuid, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Alert(Base):
    """One Sigma (or fallback) detection on a host. Repeated hits are merged into one row."""

    __tablename__ = "alerts"
    __table_args__ = (CheckConstraint("detection IN ('sigma', 'fallback')", name="ck_alerts_detection"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    rule_title: Mapped[str] = mapped_column(String(500), nullable=False)
    rule_file: Mapped[str | None] = mapped_column(String(255), nullable=True)
    technique_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    technique_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    severity: Mapped[str] = mapped_column(String(50), nullable=False)
    detection: Mapped[str] = mapped_column(String(20), nullable=False)  # "sigma" or "fallback"
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)  # Tier 2, later
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="new")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    event_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)  # ids of the logs behind it
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    scenario: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # What fed the alert (one entry per rule: id, file, title, level, detection, techniques, tactics, hits)
    # and the ATT&CK technique ids those rules point at. Passed to the Detective as an unverified hint.
    rule_hits: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))
    mitre_hints: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))


class Log(Base):
    """One normalized event (``NormalizedEvent``) as stored."""

    __tablename__ = "logs"
    __table_args__ = (Index("ix_logs_host_timestamp", "host", "timestamp"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    event_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    process: Mapped[str | None] = mapped_column(Text, nullable=True)
    parent_process: Mapped[str | None] = mapped_column(Text, nullable=True)
    command_line: Mapped[str | None] = mapped_column(Text, nullable=True)
    user: Mapped[str | None] = mapped_column(String(255), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw: Mapped[str] = mapped_column(Text, nullable=False)
    parsed: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    scenario: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
