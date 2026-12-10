import { useQueryClient } from "@tanstack/react-query";
import { NavLink, Outlet, useNavigate } from "react-router-dom";

import { useAccessGrants, useGrantAction } from "../api/hooks";
import { useSession } from "../auth/session";
import { dateTime, relativeTime, roleName } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

/** Shown on every page while the user is working under someone else's approval. */
function GrantBanner() {
  const { membership } = useTenant();
  const end = useGrantAction();
  const g = membership.access_grant;
  if (!g) return null;
  return (
    <div className="grant-banner" role="status">
      <p>
        <strong>You're using support access in {membership.tenant_name}</strong>, until {dateTime(g.expires_at)} (
        {relativeTime(g.expires_at)}). The tenant's administrators can see everything you open.
      </p>
      <button
        type="button"
        className="btn btn-quiet"
        disabled={end.isPending}
        onClick={() => end.mutate({ id: g.id, action: "revoke", note: "Ended by the engineer" })}
      >
        End access now
      </button>
    </div>
  );
}

function AccessNavLink() {
  const { can } = useTenant();
  const isAdmin = can("access:approve");
  const grants = useAccessGrants(isAdmin);
  const waiting = (grants.data ?? []).filter((g) => g.state === "requested").length;
  return (
    <NavLink to="/access">
      Support access
      {waiting > 0 && (
        <span className="nav-badge" aria-label={`${waiting} waiting for approval`}>
          {waiting}
        </span>
      )}
    </NavLink>
  );
}

export function Layout() {
  const { me, membership, selectTenant, can } = useTenant();
  const session = useSession();
  const navigate = useNavigate();
  const qc = useQueryClient();

  const onTenantChange = (id: string) => {
    selectTenant(id);
    // Drop detail pages from the old tenant: their ids mean nothing in the new one.
    navigate("/");
    qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
  };

  const roles = membership.roles.map(roleName).join(", ");

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-name">EHS Security Center</span>
          <span className="brand-sub">
            SOC – Powered by AI <b>KITSUNE</b>
          </span>
        </div>

        <div className="tenant-switch">
          {me.memberships.length > 1 ? (
            <>
              <label htmlFor="tenant">Tenant</label>
              <select id="tenant" value={membership.tenant_id} onChange={(e) => onTenantChange(e.target.value)}>
                {me.memberships.map((m) => (
                  <option key={m.tenant_id} value={m.tenant_id}>
                    {m.tenant_name}
                  </option>
                ))}
              </select>
            </>
          ) : (
            <span className="tenant-single">{membership.tenant_name}</span>
          )}
          <span className="tenant-role">{roles}</span>
        </div>

        <nav className="nav" aria-label="Main">
          <NavLink to="/" end>
            Overview
          </NavLink>
          {can("events:read") && <NavLink to="/events">Events</NavLink>}
          {can("assets:read") && <NavLink to="/assets">Assets</NavLink>}
          {can("kitsune:read") && (
            <NavLink to="/kitsune" className="nav-kitsune">
              KITSUNE
            </NavLink>
          )}
          {can("audit:read") && <NavLink to="/audit">Audit log</NavLink>}
          {(can("access:approve") || can("access:request") || can("audit:read")) && <AccessNavLink />}
        </nav>

        <div className="sidebar-foot">
          {session.demo && <span className="demo-flag">Demo data. Nothing here is real.</span>}
          <span className="who">{me.display_name ?? me.email ?? session.name}</span>
          <button type="button" className="link-button" onClick={() => void session.signOut()}>
            Sign out
          </button>
        </div>
      </aside>
      <main id="main">
        <GrantBanner />
        <Outlet />
      </main>
    </div>
  );
}
