"""KITSUNE cost controls: per-incident grouping key and a "skipped" queue state.

Revision ID: 0007
Create Date: 2026-12-22

group_key (asset:rule) lets the queue take only the first event of a burst. Items the worker
won't analyse (below the minimum severity, or too old) are marked "skipped" instead of
staying pending forever.
"""
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

UPGRADE_SQL = """
ALTER TABLE kitsune_queue ADD COLUMN group_key text;
CREATE INDEX kitsune_queue_group ON kitsune_queue (tenant_id, group_key, enqueued_at);
ALTER TABLE kitsune_queue DROP CONSTRAINT IF EXISTS kitsune_queue_state_check;
ALTER TABLE kitsune_queue ADD CONSTRAINT kitsune_queue_state_check
    CHECK (state IN ('pending', 'in_progress', 'done', 'dead_letter', 'skipped'));
"""

DOWNGRADE_SQL = """
UPDATE kitsune_queue SET state = 'done' WHERE state = 'skipped';
ALTER TABLE kitsune_queue DROP CONSTRAINT IF EXISTS kitsune_queue_state_check;
ALTER TABLE kitsune_queue ADD CONSTRAINT kitsune_queue_state_check
    CHECK (state IN ('pending', 'in_progress', 'done', 'dead_letter'));
DROP INDEX IF EXISTS kitsune_queue_group;
ALTER TABLE kitsune_queue DROP COLUMN IF EXISTS group_key;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
