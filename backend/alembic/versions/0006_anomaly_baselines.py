"""Anomaly worker: tenant list function and an index for per-asset baselines.

Revision ID: 0006
Create Date: 2026-12-14

The anomaly worker runs without a tenant first, to find the tenants to evaluate; this
function returns their ids only (like ehs_kitsune_tenants_with_work). Everything else it
reads runs in the tenant's RLS context.
"""
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

UPGRADE_SQL = """
CREATE INDEX security_events_tenant_asset_time ON security_events (tenant_id, asset_id, event_time);

CREATE FUNCTION ehs_tenants_for_anomaly()
RETURNS TABLE (tenant_id text)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
    SELECT t.id FROM tenants t WHERE t.status = 'active' ORDER BY t.id;
$$;
REVOKE ALL ON FUNCTION ehs_tenants_for_anomaly() FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ehs_app') THEN
        GRANT EXECUTE ON FUNCTION ehs_tenants_for_anomaly() TO ehs_app;
    END IF;
END $$;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS ehs_tenants_for_anomaly(); "
               "DROP INDEX IF EXISTS security_events_tenant_asset_time;")
