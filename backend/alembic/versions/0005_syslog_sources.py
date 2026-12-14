"""Syslog sources: devices that send syslog to a Wazuh manager (firewalls, switches).

Revision ID: 0005
Create Date: 2026-12-14

Wazuh files syslog alerts under the manager's own agent (000) with the sender's IP in
`location`. Without this table every syslog alert lands in the manager's site. A syslog
source maps (engine instance, sender IP) to the tenant, site and asset that own the device.
Tenant-owned rows (RLS) like agents; ingest resolves them through a SECURITY DEFINER
function, as it does for agents.
"""
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

CUR_TENANT = "nullif(current_setting('app.tenant_id', true), '')"

UPGRADE_SQL = f"""
CREATE TABLE syslog_sources (
    id               text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id        text NOT NULL,
    site_id          text NOT NULL,
    asset_id         text NOT NULL,
    engine_instance  text NOT NULL,
    source_ip        inet NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    revoked_at       timestamptz,
    UNIQUE (engine_instance, source_ip),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id)  REFERENCES sites  (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id)
);

ALTER TABLE syslog_sources ENABLE ROW LEVEL SECURITY;
CREATE POLICY syslog_sources_isolation ON syslog_sources
    USING (tenant_id = {CUR_TENANT}) WITH CHECK (tenant_id = {CUR_TENANT});

CREATE FUNCTION ehs_resolve_syslog_source(p_engine_instance text, p_source_ip inet)
RETURNS TABLE (source_id text, tenant_id text, site_id text, asset_id text)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
    SELECT s.id, s.tenant_id, s.site_id, s.asset_id
    FROM syslog_sources s
    WHERE s.engine_instance = p_engine_instance
      AND s.source_ip = p_source_ip
      AND s.revoked_at IS NULL;
$$;
REVOKE ALL ON FUNCTION ehs_resolve_syslog_source(text, inet) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ehs_app') THEN
        GRANT SELECT, INSERT, UPDATE ON syslog_sources TO ehs_app;
        GRANT EXECUTE ON FUNCTION ehs_resolve_syslog_source(text, inet) TO ehs_app;
    END IF;
END $$;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS ehs_resolve_syslog_source(text, inet); "
               "DROP TABLE IF EXISTS syslog_sources;")
