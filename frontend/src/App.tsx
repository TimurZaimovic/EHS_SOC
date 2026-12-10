import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Route, Routes } from "react-router-dom";

import { ApiError } from "./api/client";
import { useMe } from "./api/hooks";
import { Layout } from "./components/Layout";
import { ErrorState } from "./components/States";
import { AccessPage } from "./pages/Access";
import { AssetDetailPage } from "./pages/AssetDetail";
import { AssetsPage } from "./pages/Assets";
import { AuditPage } from "./pages/Audit";
import { EventsPage } from "./pages/Events";
import { KitsunePage } from "./pages/Kitsune";
import { NotFoundPage } from "./pages/NotFound";
import { OverviewPage } from "./pages/Overview";
import { TenantProvider } from "./tenant/TenantContext";

export function makeQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // 4xx answers won't change on retry; network blips might.
        retry: (count, err) => !(err instanceof ApiError && err.status < 500) && count < 2,
        refetchOnWindowFocus: true,
      },
    },
  });
}

function NoTenant({ platformAdmin }: { platformAdmin: boolean }) {
  return (
    <div className="splash">
      <div className="panel state-box">
        <h2>Your account isn't linked to a tenant yet</h2>
        <p>
          {platformAdmin
            ? "You are a platform administrator. Tenant administration isn't in the portal yet; use the API for now."
            : "Ask your tenant administrator, or EHS, to add you to your organisation."}
        </p>
      </div>
    </div>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<OverviewPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="events/:eventId" element={<EventsPage />} />
        <Route path="assets" element={<AssetsPage />} />
        <Route path="assets/:assetId" element={<AssetDetailPage />} />
        <Route path="kitsune" element={<KitsunePage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="access" element={<AccessPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

function Portal() {
  const me = useMe();
  if (me.isPending) {
    return (
      <div className="splash">
        <p className="muted" role="status">
          Loading your account…
        </p>
      </div>
    );
  }
  if (me.isError) {
    return (
      <div className="splash">
        <ErrorState error={me.error} what="your account" />
      </div>
    );
  }
  if (me.data.memberships.length === 0) return <NoTenant platformAdmin={me.data.platform_role === "platform_super_admin"} />;
  return (
    <TenantProvider me={me.data}>
      <AppRoutes />
    </TenantProvider>
  );
}

export function App({ queryClient }: { queryClient: QueryClient }) {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Portal />
      </BrowserRouter>
    </QueryClientProvider>
  );
}
