"""add the investigation tables

``investigations``, ``context_requests``, ``actions``, ``approvals``, ``audit_log``,
``blocklist``, ``isolated_hosts`` and ``killed_processes`` (docs/PROJECT_PLAN.md 7.1).

The plan's "incidents" table is ``investigations`` here, because the scan engine already
owns a table called ``incidents``. This migration only adds tables.

The LangGraph checkpoint tables are not here: the library creates them itself
(app/orchestration/checkpointer.py) and alembic/env.py tells autogenerate to ignore them.

Revision ID: e8a4d7c1f390
Revises: b5e2c8d0a913
Create Date: 2026-12-17 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'e8a4d7c1f390'
down_revision: Union[str, Sequence[str], None] = 'b5e2c8d0a913'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONB = postgresql.JSONB(astext_type=sa.Text())


def _id() -> sa.Column:
    return sa.Column('id', sa.Uuid(), nullable=False)


def _created_at() -> sa.Column:
    return sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False)


def _investigation(ondelete: str) -> list:
    """The investigation_id column and its foreign key."""
    return [
        sa.Column('investigation_id', sa.Uuid(), nullable=ondelete == 'SET NULL'),
        sa.ForeignKeyConstraint(['investigation_id'], ['investigations.id'], ondelete=ondelete),
    ]


CHILD_TABLES = ('context_requests', 'actions', 'approvals', 'audit_log', 'blocklist', 'isolated_hosts', 'killed_processes')


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'investigations',
        _id(),
        sa.Column('alert_id', sa.Uuid(), nullable=False),
        sa.Column('state', JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column('stage', sa.String(length=20), nullable=False),
        sa.Column('technique_id', sa.String(length=32), nullable=True),
        sa.Column('technique_name', sa.String(length=255), nullable=True),
        sa.Column('confidence', sa.Float(), nullable=True),
        sa.Column('confidence_breakdown', JSONB, nullable=True),
        sa.Column('decision', sa.String(length=10), nullable=True),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(length=50), nullable=False),
        sa.Column('proposed_action', JSONB, nullable=True),
        _created_at(),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('closed_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("stage IN ('watcher', 'detective', 'gate', 'bouncer', 'human', 'closed')", name='ck_investigations_stage'),
        sa.CheckConstraint("decision IN ('auto', 'human', 'dismiss')", name='ck_investigations_decision'),
        sa.CheckConstraint(
            "status IN ('open', 'blocked', 'approved', 'rejected', 'escalated', 'dismissed')", name='ck_investigations_status'
        ),
        sa.ForeignKeyConstraint(['alert_id'], ['alerts.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('alert_id', name='uq_investigations_alert'),
    )
    op.create_index('ix_investigations_stage_created_at', 'investigations', ['stage', 'created_at'])

    op.create_table(
        'context_requests',
        _id(),
        *_investigation('CASCADE'),
        sa.Column('requested_by', sa.String(length=50), nullable=False),
        sa.Column('query', JSONB, nullable=False),
        sa.Column('result_summary', sa.Text(), nullable=False),
        _created_at(),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'actions',
        _id(),
        *_investigation('CASCADE'),
        sa.Column('type', sa.String(length=20), nullable=False),
        sa.Column('target', sa.Text(), nullable=False),
        sa.Column('mode', sa.String(length=10), nullable=False),
        sa.Column('executed_by', sa.String(length=10), nullable=False),
        sa.Column('success', sa.Boolean(), nullable=False),
        sa.Column('detail', sa.Text(), nullable=True),
        _created_at(),
        sa.CheckConstraint("type IN ('block_ip', 'kill_process', 'isolate_host')", name='ck_actions_type'),
        sa.CheckConstraint("mode IN ('simulated', 'real')", name='ck_actions_mode'),
        sa.CheckConstraint("executed_by IN ('bouncer', 'analyst')", name='ck_actions_executed_by'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'approvals',
        _id(),
        *_investigation('CASCADE'),
        sa.Column('analyst', sa.String(length=255), nullable=False),
        sa.Column('decision', sa.String(length=10), nullable=False),
        sa.Column('comment', sa.Text(), nullable=True),
        _created_at(),
        sa.CheckConstraint("decision IN ('approve', 'reject', 'escalate')", name='ck_approvals_decision'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'audit_log',
        sa.Column('id', sa.BigInteger(), sa.Identity(always=True), nullable=False),
        *_investigation('SET NULL'),
        sa.Column('actor', sa.String(length=255), nullable=False),
        sa.Column('event', sa.String(length=64), nullable=False),
        sa.Column('input_summary', sa.Text(), nullable=True),
        sa.Column('result', sa.Text(), nullable=True),
        sa.Column('details', JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False),
        _created_at(),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'blocklist',
        sa.Column('ip', sa.String(length=64), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        *_investigation('SET NULL'),
        _created_at(),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('ip'),
    )
    op.create_table(
        'isolated_hosts',
        _id(),
        sa.Column('host', sa.String(length=255), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        *_investigation('SET NULL'),
        _created_at(),
        sa.Column('released_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'uq_isolated_hosts_active', 'isolated_hosts', ['host'], unique=True, postgresql_where=sa.text('released_at IS NULL')
    )
    op.create_table(
        'killed_processes',
        _id(),
        sa.Column('host', sa.String(length=255), nullable=False),
        sa.Column('process_guid', sa.String(length=40), nullable=False),
        sa.Column('image', sa.Text(), nullable=True),
        sa.Column('reason', sa.Text(), nullable=False),
        *_investigation('SET NULL'),
        _created_at(),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('host', 'process_guid', name='uq_killed_processes_host_guid'),
    )
    for table in CHILD_TABLES:
        op.create_index(f'ix_{table}_investigation_id', table, ['investigation_id'])


def downgrade() -> None:
    """Downgrade schema."""
    for table in reversed(CHILD_TABLES):
        op.drop_table(table)  # its indexes go with it
    op.drop_table('investigations')
