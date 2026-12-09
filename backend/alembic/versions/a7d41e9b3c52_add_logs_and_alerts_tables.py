"""add logs and alerts tables

Adds the live-pipeline tables on top of the initial scan tables (c035b7fc1009).
Nothing from the initial migration is changed.

Revision ID: a7d41e9b3c52
Revises: c035b7fc1009
Create Date: 2026-12-09 21:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'a7d41e9b3c52'
down_revision: Union[str, Sequence[str], None] = 'c035b7fc1009'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # alerts first: logs.alert_id points at it.
    op.create_table('alerts',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('host', sa.String(length=255), nullable=False),
    sa.Column('rule_title', sa.String(length=500), nullable=False),
    sa.Column('rule_file', sa.String(length=255), nullable=True),
    sa.Column('technique_id', sa.String(length=32), nullable=True),
    sa.Column('technique_name', sa.String(length=255), nullable=True),
    sa.Column('severity', sa.String(length=50), nullable=False),
    sa.Column('detection', sa.String(length=20), nullable=False),
    sa.Column('anomaly_score', sa.Float(), nullable=True),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('event_ids', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('hit_count', sa.Integer(), nullable=False),
    sa.Column('scenario', sa.String(length=64), nullable=True),
    sa.CheckConstraint("detection IN ('sigma', 'fallback')", name='ck_alerts_detection'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_alerts_host'), 'alerts', ['host'], unique=False)
    op.create_index(op.f('ix_alerts_technique_id'), 'alerts', ['technique_id'], unique=False)
    op.create_index(op.f('ix_alerts_last_seen'), 'alerts', ['last_seen'], unique=False)
    op.create_table('logs',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False),
    sa.Column('host', sa.String(length=255), nullable=False),
    sa.Column('event_id', sa.Integer(), nullable=False),
    sa.Column('process', sa.Text(), nullable=True),
    sa.Column('parent_process', sa.Text(), nullable=True),
    sa.Column('command_line', sa.Text(), nullable=True),
    sa.Column('user', sa.String(length=255), nullable=True),
    sa.Column('src_ip', sa.String(length=64), nullable=True),
    sa.Column('dst_ip', sa.String(length=64), nullable=True),
    sa.Column('raw', sa.Text(), nullable=False),
    sa.Column('parsed', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('scenario', sa.String(length=64), nullable=True),
    sa.Column('alert_id', sa.Uuid(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['alert_id'], ['alerts.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_logs_timestamp'), 'logs', ['timestamp'], unique=False)
    op.create_index('ix_logs_host_timestamp', 'logs', ['host', 'timestamp'], unique=False)
    op.create_index(op.f('ix_logs_event_id'), 'logs', ['event_id'], unique=False)
    op.create_index(op.f('ix_logs_scenario'), 'logs', ['scenario'], unique=False)
    op.create_index(op.f('ix_logs_alert_id'), 'logs', ['alert_id'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_logs_alert_id'), table_name='logs')
    op.drop_index(op.f('ix_logs_scenario'), table_name='logs')
    op.drop_index(op.f('ix_logs_event_id'), table_name='logs')
    op.drop_index('ix_logs_host_timestamp', table_name='logs')
    op.drop_index(op.f('ix_logs_timestamp'), table_name='logs')
    op.drop_table('logs')
    op.drop_index(op.f('ix_alerts_last_seen'), table_name='alerts')
    op.drop_index(op.f('ix_alerts_technique_id'), table_name='alerts')
    op.drop_index(op.f('ix_alerts_host'), table_name='alerts')
    op.drop_table('alerts')
