"""add a GIN index on logs.parsed

``fetch_context()`` follows a process's parent chain by Sysmon ProcessGuid and finds
every event of a process (ProcessGuid / SourceProcessGuid / TargetProcessGUID, ...).
Those keys live in ``parsed``; a ``jsonb_path_ops`` GIN index serves the
``parsed @> '{"ProcessGuid": "..."}'`` lookups for all of them, at any age.

Only ``logs`` changes.

Revision ID: b5e2c8d0a913
Revises: f1c3a9e7b204
Create Date: 2026-12-12 16:00:00.000000

"""
from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'b5e2c8d0a913'
down_revision: Union[str, Sequence[str], None] = 'f1c3a9e7b204'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_index(
        "ix_logs_parsed_path", "logs", ["parsed"], postgresql_using="gin", postgresql_ops={"parsed": "jsonb_path_ops"}
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_logs_parsed_path", table_name="logs")
