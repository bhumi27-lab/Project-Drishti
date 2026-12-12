"""add correlation_key to alerts

The Watcher merges hits on the same host for the same ATT&CK technique within a
time window into one alert (docs/PROJECT_PLAN.md 7.4). ``correlation_key`` is that
technique, without the sub-technique (``T1003.001`` -> ``T1003``), or
``rule:<rule file>`` for a rule with no technique tag. It is stored so the open
alert can be found in the database (and survives a restart), with an index on
(host, correlation_key, last_seen).

Existing rows get their key from technique_id / rule_file. Only ``alerts`` changes.

Revision ID: f1c3a9e7b204
Revises: d2b8f41c6e07
Create Date: 2026-12-12 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'f1c3a9e7b204'
down_revision: Union[str, Sequence[str], None] = 'd2b8f41c6e07'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('alerts', sa.Column('correlation_key', sa.String(length=255), nullable=True))
    op.execute(
        """
        UPDATE alerts SET correlation_key = CASE
            WHEN technique_id IS NOT NULL THEN upper(split_part(technique_id, '.', 1))
            ELSE 'rule:' || coalesce(rule_file, rule_title)
        END
        """
    )
    op.alter_column('alerts', 'correlation_key', nullable=False)
    op.create_index('ix_alerts_host_correlation_last_seen', 'alerts', ['host', 'correlation_key', 'last_seen'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('ix_alerts_host_correlation_last_seen', table_name='alerts')
    op.drop_column('alerts', 'correlation_key')
