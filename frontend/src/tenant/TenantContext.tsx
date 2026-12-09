import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

import type { Me, Membership, Permission } from "../api/types";

interface TenantValue {
  me: Me;
  tenantId: string;
  membership: Membership;
  can: (p: Permission) => boolean;
  selectTenant: (tenantId: string) => void;
}

const Ctx = createContext<TenantValue | null>(null);
const STORAGE_KEY = "ehs.selectedTenant";

function readStored(): string | null {
  try {
    return sessionStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

/** Picks the tenant to show: the stored choice if the user still belongs to it, else the first. */
export function initialTenant(me: Me, stored: string | null): Membership | null {
  return me.memberships.find((m) => m.tenant_id === stored) ?? me.memberships[0] ?? null;
}

export function TenantProvider({ me, children }: { me: Me; children: ReactNode }) {
  const [tenantId, setTenantId] = useState<string | null>(() => initialTenant(me, readStored())?.tenant_id ?? null);
  const membership = me.memberships.find((m) => m.tenant_id === tenantId) ?? me.memberships[0];

  const selectTenant = useCallback(
    (id: string) => {
      if (!me.memberships.some((m) => m.tenant_id === id)) return;
      setTenantId(id);
      try {
        sessionStorage.setItem(STORAGE_KEY, id);
      } catch {
        /* storage unavailable: selection lasts for this page only */
      }
    },
    [me],
  );

  const value = useMemo<TenantValue | null>(() => {
    if (!membership) return null;
    const perms = new Set(membership.permissions);
    return {
      me,
      tenantId: membership.tenant_id,
      membership,
      can: (p) => perms.has(p),
      selectTenant,
    };
  }, [me, membership, selectTenant]);

  if (!value) return null;
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useTenant(): TenantValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useTenant outside TenantProvider");
  return v;
}
