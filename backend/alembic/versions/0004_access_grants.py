"""Time-limited support access grants (acceptance criterion 10).

Revision ID: 0004
Create Date: 2026-12-10

An EHS support engineer requests access to a tenant; that tenant's admin approves or
rejects it. An approved grant adds permissions for a fixed time and can be revoked at
any time. Rows are tenant-owned (RLS) like every other tenant table.
"""
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

CUR_TENANT = "nullif(current_setting('app.tenant_id', true), '')"
CUR_USER = "nullif(current_setting('app.user_id', true), '')"

UPGRADE_SQL = f"""
CREATE TABLE access_grants (
    id                text PRIMARY KEY CHECK (length(id) = 26),
    tenant_id         text NOT NULL REFERENCES tenants(id),
    grantee_user_id   text NOT NULL REFERENCES users(id),
    scope             text NOT NULL CHECK (scope IN ('view', 'enrollment')),
    reason            text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
    ticket_ref        text CHECK (length(ticket_ref) <= 100),
    duration_minutes  integer NOT NULL CHECK (duration_minutes BETWEEN 15 AND 1440),
    status            text NOT NULL DEFAULT 'requested'
                      CHECK (status IN ('requested', 'approved', 'rejected', 'revoked', 'cancelled')),
    requested_at      timestamptz NOT NULL DEFAULT now(),
    decided_by        text REFERENCES users(id),
    decided_at        timestamptz,
    decision_note     text CHECK (length(decision_note) <= 500),
    starts_at         timestamptz,
    expires_at        timestamptz,
    revoked_by        text REFERENCES users(id),
    revoked_at        timestamptz,
    -- Nobody approves their own request.
    CHECK (decided_by IS NULL OR decided_by <> grantee_user_id),
    -- An approved grant has a window no longer than what was requested.
    CHECK (status <> 'approved' OR (starts_at IS NOT NULL AND expires_at IS NOT NULL
           AND expires_at <= starts_at + make_interval(mins => duration_minutes))),
    UNIQUE (tenant_id, id)
);
CREATE INDEX access_grants_active ON access_grants (tenant_id, grantee_user_id, status, expires_at);

ALTER TABLE access_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY access_grants_isolation ON access_grants
    USING (tenant_id = {CUR_TENANT}) WITH CHECK (tenant_id = {CUR_TENANT});

-- The calling user's own active grants across tenants (for /me, before a tenant is
-- selected). Reads the user from the request context, not from a parameter, so it
-- can't be used to look up anyone else.
CREATE FUNCTION ehs_my_active_grants()
RETURNS TABLE (grant_id text, tenant_id text, scope text, expires_at timestamptz)
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public, pg_temp AS $$
    SELECT g.id, g.tenant_id, g.scope, g.expires_at
    FROM access_grants g
    WHERE g.grantee_user_id = {CUR_USER}
      AND g.status = 'approved' AND g.starts_at <= now() AND g.expires_at > now();
$$;
REVOKE ALL ON FUNCTION ehs_my_active_grants() FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ehs_app') THEN
        GRANT SELECT, INSERT, UPDATE ON access_grants TO ehs_app;
        GRANT EXECUTE ON FUNCTION ehs_my_active_grants() TO ehs_app;
    END IF;
END $$;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS ehs_my_active_grants(); DROP TABLE IF EXISTS access_grants;")
