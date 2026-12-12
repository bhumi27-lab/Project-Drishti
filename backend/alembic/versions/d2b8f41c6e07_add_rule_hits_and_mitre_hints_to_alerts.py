"""add rule_hits and mitre_hints to alerts

Watcher Tier 1 passes on what fired and which ATT&CK techniques it points at
(docs/PROJECT_PLAN.md 7.1, 7.4):

* ``rule_hits``: one entry per rule that fed the alert: rule id, file, title, level,
  detection ("sigma" | "fallback"), techniques, tactics, number of hits.
* ``mitre_hints``: technique ids from those rules' tags, no duplicates.

Existing rows are filled in from their single rule. Only ``alerts`` changes; the
initial scan tables (c035b7fc1009) are untouched.

Revision ID: d2b8f41c6e07
Revises: a7d41e9b3c52
Create Date: 2026-12-12 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'd2b8f41c6e07'
down_revision: Union[str, Sequence[str], None] = 'a7d41e9b3c52'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('alerts', sa.Column('rule_hits', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False))
    op.add_column('alerts', sa.Column('mitre_hints', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False))
    # Rows written before this migration had exactly one rule: describe it.
    op.execute(
        """
        UPDATE alerts SET
            rule_hits = jsonb_build_array(jsonb_build_object(
                'rule_id', NULL,
                'rule_file', rule_file,
                'title', rule_title,
                'level', severity,
                'detection', detection,
                'techniques', CASE WHEN technique_id IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(technique_id) END,
                'tactics', '[]'::jsonb,
                'hits', hit_count
            )),
            mitre_hints = CASE WHEN technique_id IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(technique_id) END
        """
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('alerts', 'mitre_hints')
    op.drop_column('alerts', 'rule_hits')
