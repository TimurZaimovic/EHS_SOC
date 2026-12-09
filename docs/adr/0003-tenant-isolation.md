# ADR-0003: Tenant isolation model

- Status: Accepted
- Date: 2026-12-09

## Layers (all mandatory)

1. **Identity → context.** The API verifies the OIDC token, finds the user, loads the
   user's memberships, and picks the active tenant. A client may *ask* for a tenant
   with the `X-EHS-Tenant` header, but the request is refused unless the user has an
   active membership there. Request bodies never contain `tenant_id`
   (Pydantic models use `extra="forbid"`).
2. **Application authorization.** Every endpoint declares a permission. Roles map to
   permissions; anything not granted is denied.
3. **Explicit query scoping.** Every tenant-owned query filters by the context
   tenant id.
4. **PostgreSQL Row-Level Security.** The API connects as `ehs_app`, which does not own
   the tables, so RLS always applies. Each transaction sets `app.tenant_id` and
   `app.user_id` with `set_config(..., is_local => true)`. With no tenant set, tenant
   tables return zero rows.
5. **Composite foreign keys.** Child rows reference `(tenant_id, parent_id)`, so a row
   cannot point at another tenant's site or asset even if application code is wrong.

## Cross-tenant operations

Some operations must happen before a tenant is known (redeeming an enrollment token,
mapping an incoming Wazuh alert to its agent). These use narrow `SECURITY DEFINER`
functions that return only the tenant/site ids for one exact key. After that, the
code sets the tenant context and continues under RLS.

## Platform administrators

`EHS Platform Super Admin` can create tenants and see platform-level audit, but has no
routine access to tenant events (System Design §5). Platform endpoints set
`app.platform = 'on'`, which RLS only honours on `tenants`, `memberships` (insert) and
platform audit rows.

## Audit

`audit_records` is append-only: `ehs_app` has no UPDATE/DELETE privilege and a trigger
rejects modification by any role.

## Tests

`backend/tests/test_isolation.py` covers ID substitution, tenant-header spoofing,
body-injected `tenant_id`, RLS without application filters, analysts limited to
assigned tenants, and platform admin event access.
