"""Initial schema: tenancy, identity, assets, agents, enrollment, events, audit, KITSUNE.

Revision ID: 0001
Create Date: 2026-12-09

Tenant isolation (ADR-0003):
  * every tenant-owned table has tenant_id NOT NULL and RLS enabled
  * the application role (ehs_app) does not own the tables, so RLS always applies
  * child rows use composite FKs (tenant_id, parent_id) so they cannot cross tenants
  * cross-tenant lookups go through narrow SECURITY DEFINER functions
"""
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

# Helpers used inside policies. nullif(...,'') so an unset/empty setting never matches.
CUR_TENANT = "nullif(current_setting('app.tenant_id', true), '')"
CUR_USER = "nullif(current_setting('app.user_id', true), '')"
IS_PLATFORM = "coalesce(current_setting('app.platform', true), '') = 'on'"

TENANT_TABLES = [
    "sites",
    "assets",
    "agents",
    "enrollment_tokens",
    "security_events",
    "kitsune_schedules",
    "kitsune_queue",
    "kitsune_runs",
]

SCHEMA_SQL = f"""
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------- tenancy
CREATE TABLE tenants (
    id            text PRIMARY KEY CHECK (length(id) = 26),
    name          text NOT NULL UNIQUE,
    status        text NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'suspended', 'offboarding')),
    hosting_mode  text NOT NULL CHECK (hosting_mode IN ('ehs_hosted', 'on_premise')),
    service_mode  text NOT NULL CHECK (service_mode IN ('managed_soc', 'customer_managed', 'hybrid')),
    region        text NOT NULL DEFAULT 'eu',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sites (
    id             text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id      text NOT NULL REFERENCES tenants(id),
    name           text NOT NULL,
    timezone       text NOT NULL DEFAULT 'UTC',
    location_label text,
    status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

-- ---------------------------------------------------------------- identity
-- Users are global identities (one person may belong to several tenants).
CREATE TABLE users (
    id               text PRIMARY KEY CHECK (length(id) = 26),
    issuer           text NOT NULL,
    subject          text NOT NULL,
    email            text,
    display_name     text,
    platform_role    text CHECK (platform_role IN ('platform_super_admin')),
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

CREATE TABLE memberships (
    id          text PRIMARY KEY CHECK (length(id) = 26),
    user_id     text NOT NULL REFERENCES users(id),
    tenant_id   text NOT NULL REFERENCES tenants(id),
    role        text NOT NULL CHECK (role IN (
                    'ehs_soc_manager', 'ehs_soc_analyst', 'ehs_support_engineer',
                    'tenant_admin', 'tenant_security_operator', 'tenant_viewer')),
    status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    expires_at  timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, tenant_id, role)
);

-- ---------------------------------------------------------------- assets & agents
CREATE TABLE assets (
    id           text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id    text NOT NULL,
    site_id      text NOT NULL,
    asset_type   text NOT NULL CHECK (asset_type IN ('endpoint', 'server', 'firewall', 'sensor', 'service')),
    hostname     text NOT NULL,
    os_name      text,
    os_version   text,
    criticality  text NOT NULL DEFAULT 'normal' CHECK (criticality IN ('low', 'normal', 'high', 'critical')),
    status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id) REFERENCES sites (tenant_id, id)
);

CREATE TABLE agents (
    id               text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id        text NOT NULL,
    site_id          text NOT NULL,
    asset_id         text NOT NULL,
    engine           text NOT NULL DEFAULT 'wazuh' CHECK (engine IN ('wazuh')),
    engine_instance  text NOT NULL,   -- which Wazuh manager/security domain
    engine_agent_id  text NOT NULL,   -- Wazuh agent id, e.g. '001'
    engine_version   text,
    status           text NOT NULL DEFAULT 'enrolled'
                     CHECK (status IN ('enrolled', 'active', 'disconnected', 'revoked')),
    enrolled_at      timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz,
    revoked_at       timestamptz,
    UNIQUE (engine_instance, engine_agent_id),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, site_id)  REFERENCES sites  (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id)
);

CREATE TABLE enrollment_tokens (
    id             text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id      text NOT NULL,
    site_id        text NOT NULL,
    token_hash     text NOT NULL UNIQUE,      -- sha256 hex; plaintext is never stored
    token_prefix   text NOT NULL,             -- first chars, for display only
    created_by     text NOT NULL REFERENCES users(id),
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    used_by_agent  text,
    revoked_at     timestamptz,
    FOREIGN KEY (tenant_id, site_id) REFERENCES sites (tenant_id, id)
);

-- ---------------------------------------------------------------- events
-- EHS Common Event Schema v1. Raw payloads stay in the source store (raw_reference),
-- which keeps free-text log content (possible PHI) out of the platform database.
CREATE TABLE security_events (
    event_id           text PRIMARY KEY CHECK (length(event_id) = 26),
    tenant_id          text NOT NULL,
    site_id            text NOT NULL,
    asset_id           text,
    source_type        text NOT NULL CHECK (source_type IN ('wazuh', 'suricata', 'firewall', 'greenbone', 'platform')),
    source_id          text NOT NULL,
    event_time         timestamptz NOT NULL,
    ingest_time        timestamptz NOT NULL DEFAULT now(),
    category           text NOT NULL CHECK (category IN (
                           'authentication', 'process', 'network', 'vulnerability',
                           'integrity', 'platform', 'other')),
    severity           text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    original_severity  text,
    src_ip             inet,
    dst_ip             inet,
    rule_id            text,
    title              text,
    raw_reference      text NOT NULL,
    dedup_key          text NOT NULL,
    correlation_id     text,
    schema_version     text NOT NULL DEFAULT '1.0',
    UNIQUE (tenant_id, dedup_key),
    UNIQUE (tenant_id, event_id),
    FOREIGN KEY (tenant_id, site_id)  REFERENCES sites  (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id)
);
CREATE INDEX security_events_tenant_time ON security_events (tenant_id, event_time DESC);

-- Alerts that could not be mapped to a known agent. No tenant; platform-only visibility.
CREATE TABLE ingest_quarantine (
    id               text PRIMARY KEY CHECK (length(id) = 26),
    engine_instance  text NOT NULL,
    engine_agent_id  text,
    rule_id          text,
    raw_reference    text NOT NULL,
    reason           text NOT NULL,
    received_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE integration_cursors (
    name        text PRIMARY KEY,
    cursor      jsonb NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- audit (append-only)
CREATE TABLE audit_records (
    id              text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id       text REFERENCES tenants(id),   -- NULL = platform-level record
    actor_type      text NOT NULL CHECK (actor_type IN ('user', 'service', 'agent', 'kitsune', 'system')),
    actor_id        text NOT NULL,
    action          text NOT NULL,
    target_type     text,
    target_id       text,
    outcome         text NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    reason          text,
    details         jsonb NOT NULL DEFAULT '{{}}'::jsonb,
    correlation_id  text,
    occurred_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_records_tenant_time ON audit_records (tenant_id, occurred_at DESC);

CREATE FUNCTION ehs_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_records is append-only';
END $$;
CREATE TRIGGER audit_records_no_update BEFORE UPDATE OR DELETE ON audit_records
    FOR EACH ROW EXECUTE FUNCTION ehs_audit_immutable();
CREATE TRIGGER audit_records_no_truncate BEFORE TRUNCATE ON audit_records
    FOR EACH STATEMENT EXECUTE FUNCTION ehs_audit_immutable();

-- ---------------------------------------------------------------- KITSUNE
CREATE TABLE kitsune_schedules (
    tenant_id      text PRIMARY KEY REFERENCES tenants(id),
    timezone       text NOT NULL DEFAULT 'Europe/Sarajevo',
    windows        jsonb NOT NULL DEFAULT '[]'::jsonb,  -- [{{"days":[0..6],"start":"08:00","end":"12:00"}}]
    paused         boolean NOT NULL DEFAULT false,
    paused_reason  text,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE kitsune_queue (
    id           text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id    text NOT NULL,
    event_id     text NOT NULL,
    priority     smallint NOT NULL,
    state        text NOT NULL DEFAULT 'pending'
                 CHECK (state IN ('pending', 'in_progress', 'done', 'dead_letter')),
    attempts     smallint NOT NULL DEFAULT 0,
    enqueued_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, event_id),
    FOREIGN KEY (tenant_id, event_id) REFERENCES security_events (tenant_id, event_id)
);
CREATE INDEX kitsune_queue_pending ON kitsune_queue (tenant_id, state, priority, enqueued_at);

CREATE TABLE kitsune_runs (
    id                       text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id                text NOT NULL REFERENCES tenants(id),
    status                   text NOT NULL CHECK (status IN ('running', 'succeeded', 'failed', 'rejected_output')),
    model_provider           text NOT NULL,
    model_id                 text NOT NULL,
    prompt_template_version  text NOT NULL,
    input_refs               jsonb NOT NULL,
    output                   jsonb,
    tool_calls               jsonb NOT NULL DEFAULT '[]'::jsonb,
    started_at               timestamptz NOT NULL DEFAULT now(),
    finished_at              timestamptz,
    disposition              text CHECK (disposition IN ('accepted', 'edited', 'rejected', 'escalated')),
    disposition_by           text REFERENCES users(id),
    disposition_at           timestamptz
);

-- ---------------------------------------------------------------- RLS
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenants_read ON tenants FOR SELECT USING (
    {IS_PLATFORM}
    OR id = {CUR_TENANT}
    OR id IN (SELECT m.tenant_id FROM memberships m
              WHERE m.user_id = {CUR_USER} AND m.status = 'active')
);
CREATE POLICY tenants_write ON tenants FOR INSERT WITH CHECK ({IS_PLATFORM});
CREATE POLICY tenants_update ON tenants FOR UPDATE USING ({IS_PLATFORM}) WITH CHECK ({IS_PLATFORM});

ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY memberships_read ON memberships FOR SELECT USING (
    {IS_PLATFORM} OR user_id = {CUR_USER} OR tenant_id = {CUR_TENANT}
);
CREATE POLICY memberships_insert ON memberships FOR INSERT WITH CHECK ({IS_PLATFORM});

ALTER TABLE audit_records ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_read ON audit_records FOR SELECT USING (
    (tenant_id IS NOT NULL AND tenant_id = {CUR_TENANT})
    OR (tenant_id IS NULL AND {IS_PLATFORM})
);
CREATE POLICY audit_insert ON audit_records FOR INSERT WITH CHECK (
    tenant_id IS NOT DISTINCT FROM {CUR_TENANT}
);

ALTER TABLE ingest_quarantine ENABLE ROW LEVEL SECURITY;
CREATE POLICY quarantine_read ON ingest_quarantine FOR SELECT USING ({IS_PLATFORM});
CREATE POLICY quarantine_insert ON ingest_quarantine FOR INSERT WITH CHECK ({CUR_TENANT} IS NULL);
"""


def _tenant_policies() -> str:
    parts = []
    for t in TENANT_TABLES:
        parts.append(
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;\n"
            f"CREATE POLICY {t}_isolation ON {t} "
            f"USING (tenant_id = {CUR_TENANT}) WITH CHECK (tenant_id = {CUR_TENANT});\n"
        )
    return "\n".join(parts)


FUNCTIONS_SQL = """
-- Redeem an enrollment token exactly once. Runs as the table owner because no tenant
-- context exists yet. Returns the tenant/site for that one token and nothing else.
CREATE FUNCTION ehs_redeem_enrollment_token(p_token_hash text)
RETURNS TABLE (token_id text, tenant_id text, site_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r enrollment_tokens%ROWTYPE;
BEGIN
    SELECT * INTO r FROM enrollment_tokens t WHERE t.token_hash = p_token_hash FOR UPDATE;
    IF NOT FOUND OR r.used_at IS NOT NULL OR r.revoked_at IS NOT NULL OR r.expires_at <= now() THEN
        RETURN;  -- empty result: invalid, used, revoked or expired (deliberately indistinguishable)
    END IF;
    UPDATE enrollment_tokens SET used_at = now() WHERE id = r.id;
    token_id := r.id; tenant_id := r.tenant_id; site_id := r.site_id;
    RETURN NEXT;
END $$;

-- Map an incoming alert's (engine instance, engine agent id) to its owner.
CREATE FUNCTION ehs_resolve_agent(p_engine_instance text, p_engine_agent_id text)
RETURNS TABLE (agent_id text, tenant_id text, site_id text, asset_id text)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
    SELECT a.id, a.tenant_id, a.site_id, a.asset_id
    FROM agents a
    WHERE a.engine_instance = p_engine_instance
      AND a.engine_agent_id = p_engine_agent_id
      AND a.status <> 'revoked';
$$;

-- List tenants that have pending KITSUNE work (ids only), for the scheduler loop.
CREATE FUNCTION ehs_kitsune_tenants_with_work()
RETURNS TABLE (tenant_id text)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
    SELECT DISTINCT q.tenant_id FROM kitsune_queue q WHERE q.state = 'pending';
$$;

REVOKE ALL ON FUNCTION ehs_redeem_enrollment_token(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION ehs_resolve_agent(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION ehs_kitsune_tenants_with_work() FROM PUBLIC;
"""

GRANTS_SQL = """
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ehs_app') THEN
        GRANT USAGE ON SCHEMA public TO ehs_app;
        GRANT SELECT, INSERT, UPDATE ON
            tenants, sites, users, memberships, assets, agents, enrollment_tokens,
            security_events, ingest_quarantine, integration_cursors,
            kitsune_schedules, kitsune_queue, kitsune_runs
        TO ehs_app;
        GRANT SELECT, INSERT ON audit_records TO ehs_app;   -- no UPDATE/DELETE
        GRANT EXECUTE ON FUNCTION ehs_redeem_enrollment_token(text) TO ehs_app;
        GRANT EXECUTE ON FUNCTION ehs_resolve_agent(text, text) TO ehs_app;
        GRANT EXECUTE ON FUNCTION ehs_kitsune_tenants_with_work() TO ehs_app;
    ELSE
        RAISE WARNING 'role ehs_app does not exist; run deploy/sql/00-roles.sql first';
    END IF;
END $$;
"""


def upgrade() -> None:
    op.execute(SCHEMA_SQL)
    op.execute(_tenant_policies())
    op.execute(FUNCTIONS_SQL)
    op.execute(GRANTS_SQL)


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS ehs_kitsune_tenants_with_work();
        DROP FUNCTION IF EXISTS ehs_resolve_agent(text, text);
        DROP FUNCTION IF EXISTS ehs_redeem_enrollment_token(text);
        DROP TABLE IF EXISTS kitsune_runs, kitsune_queue, kitsune_schedules,
            integration_cursors, ingest_quarantine, security_events, enrollment_tokens,
            agents, assets, memberships, users, sites CASCADE;
        DROP TRIGGER IF EXISTS audit_records_no_update ON audit_records;
        DROP TRIGGER IF EXISTS audit_records_no_truncate ON audit_records;
        DROP TABLE IF EXISTS audit_records CASCADE;
        DROP FUNCTION IF EXISTS ehs_audit_immutable();
        DROP TABLE IF EXISTS tenants CASCADE;
        """
    )
