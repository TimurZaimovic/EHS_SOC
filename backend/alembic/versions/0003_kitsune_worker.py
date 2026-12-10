"""KITSUNE worker: claim timestamps on the queue and an index for listing runs.

Revision ID: 0003
Create Date: 2026-12-10
"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- When a worker took the item. Items stuck in_progress (worker crashed) are
        -- returned to pending after a timeout.
        ALTER TABLE kitsune_queue ADD COLUMN claimed_at timestamptz;
        ALTER TABLE kitsune_runs ADD COLUMN queue_item_id text;
        CREATE INDEX kitsune_runs_tenant_started ON kitsune_runs (tenant_id, started_at DESC);
        CREATE INDEX kitsune_runs_input_refs ON kitsune_runs USING gin (input_refs jsonb_path_ops);

        -- Tenants with work now includes items claimed before p_claimed_before (abandoned
        -- by a crashed worker), so they get picked up again. Still returns ids only.
        DROP FUNCTION ehs_kitsune_tenants_with_work();
        CREATE FUNCTION ehs_kitsune_tenants_with_work(p_claimed_before timestamptz)
        RETURNS TABLE (tenant_id text)
        LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
            SELECT DISTINCT q.tenant_id FROM kitsune_queue q
            WHERE q.state = 'pending'
               OR (q.state = 'in_progress' AND q.claimed_at < p_claimed_before);
        $$;
        REVOKE ALL ON FUNCTION ehs_kitsune_tenants_with_work(timestamptz) FROM PUBLIC;
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ehs_app') THEN
                GRANT EXECUTE ON FUNCTION ehs_kitsune_tenants_with_work(timestamptz) TO ehs_app;
            END IF;
        END $do$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS ehs_kitsune_tenants_with_work(timestamptz);
        CREATE FUNCTION ehs_kitsune_tenants_with_work()
        RETURNS TABLE (tenant_id text)
        LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
            SELECT DISTINCT q.tenant_id FROM kitsune_queue q WHERE q.state = 'pending';
        $$;
        REVOKE ALL ON FUNCTION ehs_kitsune_tenants_with_work() FROM PUBLIC;
        DO $do$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ehs_app') THEN
                GRANT EXECUTE ON FUNCTION ehs_kitsune_tenants_with_work() TO ehs_app;
            END IF;
        END $do$;
        DROP INDEX IF EXISTS kitsune_runs_input_refs;
        DROP INDEX IF EXISTS kitsune_runs_tenant_started;
        ALTER TABLE kitsune_runs DROP COLUMN IF EXISTS queue_item_id;
        ALTER TABLE kitsune_queue DROP COLUMN IF EXISTS claimed_at;
        """
    )
