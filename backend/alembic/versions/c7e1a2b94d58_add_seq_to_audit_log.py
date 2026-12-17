"""add seq to audit_log

An incident's audit entries are written to ``audit_log`` after every graph step. ``seq``
is the entry's position in the incident's own trail, and (investigation_id, seq) is
unique, so a step that is retried never writes the same entry twice. Entries from
outside a graph (the queue, an operator script) have no seq.

Only ``audit_log`` changes.

Revision ID: c7e1a2b94d58
Revises: e8a4d7c1f390
Create Date: 2026-12-17 16:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'c7e1a2b94d58'
down_revision: Union[str, Sequence[str], None] = 'e8a4d7c1f390'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('audit_log', sa.Column('seq', sa.Integer(), nullable=True))
    op.create_index('uq_audit_log_investigation_seq', 'audit_log', ['investigation_id', 'seq'], unique=True)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('uq_audit_log_investigation_seq', table_name='audit_log')
    op.drop_column('audit_log', 'seq')
