"""Agent health: record Wazuh keep-alives and list agents for the offline check.

Revision ID: 0002
Create Date: 2026-12-10

The health worker runs without a tenant (it serves every tenant on a Wazuh manager), so
it reads and writes agent liveness through two narrow SECURITY DEFINER functions.
Status changes and the resulting events are written afterwards with the owning
tenant's context, so RLS still applies to them.
"""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

UPGRADE_SQL = """
-- Record the latest keep-alive Wazuh reported for one agent. Never moves last_seen
-- backwards, and never into the future (a skewed manager clock can't hide an outage).
CREATE FUNCTION ehs_record_agent_heartbeat(
    p_engine_instance text, p_engine_agent_id text, p_last_keepalive timestamptz, p_engine_version text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_seen timestamptz := LEAST(p_last_keepalive, now());
    v_asset text;
    v_tenant text;
BEGIN
    UPDATE agents a
       SET last_seen_at = GREATEST(COALESCE(a.last_seen_at, '-infinity'::timestamptz), v_seen),
           engine_version = COALESCE(NULLIF(p_engine_version, ''), a.engine_version)
     WHERE a.engine_instance = p_engine_instance
       AND a.engine_agent_id = p_engine_agent_id
       AND a.status <> 'revoked'
    RETURNING a.asset_id, a.tenant_id INTO v_asset, v_tenant;
    IF v_asset IS NOT NULL THEN
        UPDATE assets s
           SET last_seen = GREATEST(COALESCE(s.last_seen, '-infinity'::timestamptz), v_seen)
         WHERE s.tenant_id = v_tenant AND s.id = v_asset;
    END IF;
END $$;

-- Every non-revoked agent on one Wazuh manager, with what the offline check needs.
CREATE FUNCTION ehs_agents_for_health_check(p_engine_instance text)
RETURNS TABLE (agent_id text, tenant_id text, site_id text, asset_id text, status text,
               last_seen_at timestamptz, enrolled_at timestamptz, criticality text)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
    SELECT a.id, a.tenant_id, a.site_id, a.asset_id, a.status, a.last_seen_at, a.enrolled_at, s.criticality
    FROM agents a
    JOIN assets s ON s.tenant_id = a.tenant_id AND s.id = a.asset_id
    WHERE a.engine_instance = p_engine_instance AND a.status <> 'revoked'
    ORDER BY a.id;
$$;

REVOKE ALL ON FUNCTION ehs_record_agent_heartbeat(text, text, timestamptz, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION ehs_agents_for_health_check(text) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ehs_app') THEN
        GRANT EXECUTE ON FUNCTION ehs_record_agent_heartbeat(text, text, timestamptz, text) TO ehs_app;
        GRANT EXECUTE ON FUNCTION ehs_agents_for_health_check(text) TO ehs_app;
    END IF;
END $$;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS ehs_agents_for_health_check(text);
        DROP FUNCTION IF EXISTS ehs_record_agent_heartbeat(text, text, timestamptz, text);
        """
    )
