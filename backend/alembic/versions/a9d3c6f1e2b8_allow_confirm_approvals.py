"""approvals: allow the decision "confirm" (verdict confirmed, no action taken)

Revision ID: a9d3c6f1e2b8
Revises: c7e1a2b94d58
Create Date: 2026-12-26

"""
from typing import Sequence, Union

from alembic import op


revision: str = 'a9d3c6f1e2b8'
down_revision: Union[str, Sequence[str], None] = 'c7e1a2b94d58'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _allow(decisions: str) -> None:
    op.drop_constraint('ck_approvals_decision', 'approvals', type_='check')
    op.create_check_constraint('ck_approvals_decision', 'approvals', f'decision IN ({decisions})')


def upgrade() -> None:
    _allow("'approve', 'confirm', 'reject', 'escalate'")


def downgrade() -> None:
    op.execute("UPDATE approvals SET decision = 'approve' WHERE decision = 'confirm'")  # the audit log keeps the difference
    _allow("'approve', 'reject', 'escalate'")
