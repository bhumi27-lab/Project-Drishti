"""SQLAlchemy models: logs, alerts, incidents, context_requests, actions,
approvals, audit_log, blocklist (docs/PROJECT_PLAN.md section 7.1)."""


import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


# ============================================================
# 1. SIGMA RULE CATALOG
# Stores all Sigma YAML rules available in the repository.
# ============================================================

class SigmaRule(Base):
    __tablename__ = "sigma_rules"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    rule_uuid: Mapped[str | None] = mapped_column(
        String(36),
        unique=True,
        nullable=True,
    )

    filename: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
    )

    title: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    level: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    yaml_content: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    attack_tactics: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    attack_techniques: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    attack_software: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    scan_rules: Mapped[list["ScanRule"]] = relationship(
        back_populates="sigma_rule",
    )


# ============================================================
# 2. SCANS
# Stores information about each Sigma scanning execution.
# ============================================================

class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    target_tested: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    total_rules_compiled: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    total_events_parsed: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    raw_matches: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    total_unique_rules: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    total_incidents: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    total_campaigns: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    scan_rules: Mapped[list["ScanRule"]] = relationship(
        back_populates="scan",
    )

    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="scan",
    )

    campaigns: Mapped[list["Campaign"]] = relationship(
        back_populates="scan",
    )


# ============================================================
# 3. SCAN RULES
# Records which Sigma rules were triggered in each scan.
# Stores a snapshot of rule metadata at scan time.
# ============================================================

class ScanRule(Base):
    __tablename__ = "scan_rules"

    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "sigma_rule_id",
            name="uq_scan_sigma_rule",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    sigma_rule_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("sigma_rules.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    incident_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    # Historical snapshot of the triggered rule.

    rule_title_snapshot: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    severity_snapshot: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    attack_tactics_snapshot: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    attack_techniques_snapshot: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    attack_software_snapshot: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    yaml_content_snapshot: Mapped[str] = mapped_column(Text, nullable=False)

    scan: Mapped["Scan"] = relationship(
        back_populates="scan_rules",
    )

    sigma_rule: Mapped["SigmaRule"] = relationship(
        back_populates="scan_rules",
    )

    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="scan_rule",
    )


# ============================================================
# 4. CAMPAIGNS
# Stores host-level attack campaigns.
# ============================================================

class Campaign(Base):
    __tablename__ = "campaigns"

    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "case_id",
            name="uq_scan_campaign",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    case_id: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    target_host: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )

    max_severity: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    total_incidents: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    attack_tactics: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    attack_techniques: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    attack_software: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    scan: Mapped["Scan"] = relationship(
        back_populates="campaigns",
    )

    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="campaign",
    )


# ============================================================
# 5. INCIDENTS
# Stores aggregated Sigma detection incidents.
# ============================================================

class Incident(Base):
    __tablename__ = "incidents"

    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "incident_id",
            name="uq_scan_incident",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    scan_rule_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_rules.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    campaign_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("campaigns.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    incident_id: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    computer: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )

    source_image: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    target_image: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    occurrence_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    granted_access_values: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    event_ids: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    timeline_snippets: Mapped[list] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )

    scan: Mapped["Scan"] = relationship(
        back_populates="incidents",
    )

    scan_rule: Mapped["ScanRule"] = relationship(
        back_populates="incidents",
    )

    campaign: Mapped["Campaign"] = relationship(
        back_populates="incidents",
    )
