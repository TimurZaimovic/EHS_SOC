import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { useTenant } from "../tenant/TenantContext";
import { request } from "./client";
import type {
  AccessGrant,
  Asset,
  AuditRecord,
  GrantScope,
  KitsuneDisposition,
  KitsuneRun,
  KitsuneStatus,
  KitsuneWindow,
  Me,
  SecurityEvent,
  Severity,
  Site,
} from "./types";

/** Upper bound the API allows for list endpoints. */
export const EVENT_LIMIT = 500;

export function useMe() {
  // Refetched every minute so access that was granted or has ended shows up promptly.
  return useQuery({ queryKey: ["me"], queryFn: () => request<Me>("/me"), staleTime: 30_000, refetchInterval: 60_000 });
}

// Every tenant-scoped query includes the tenant id in its key, so switching tenant
// can never show cached data from the previous one.

export function useSites() {
  const { tenantId } = useTenant();
  return useQuery({
    queryKey: ["sites", tenantId],
    queryFn: () => request<Site[]>("/sites", { tenantId }),
    staleTime: 5 * 60_000,
  });
}

export function useAssets(siteId?: string) {
  const { tenantId } = useTenant();
  const qs = siteId ? `?site_id=${encodeURIComponent(siteId)}` : "";
  return useQuery({
    queryKey: ["assets", tenantId, siteId ?? null],
    queryFn: () => request<Asset[]>(`/assets${qs}`, { tenantId }),
    refetchInterval: 60_000,
  });
}

export function useAsset(assetId: string) {
  const { tenantId } = useTenant();
  return useQuery({
    queryKey: ["asset", tenantId, assetId],
    queryFn: () => request<Asset>(`/assets/${encodeURIComponent(assetId)}`, { tenantId }),
  });
}

export interface EventFilter {
  severity?: Severity;
  since?: string; // ISO timestamp
  limit?: number;
}

export function useEvents(filter: EventFilter = {}) {
  const { tenantId } = useTenant();
  const params = new URLSearchParams();
  if (filter.severity) params.set("severity", filter.severity);
  if (filter.since) params.set("since", filter.since);
  params.set("limit", String(filter.limit ?? EVENT_LIMIT));
  return useQuery({
    queryKey: ["events", tenantId, filter.severity ?? null, filter.since ?? null, filter.limit ?? EVENT_LIMIT],
    queryFn: () => request<SecurityEvent[]>(`/events?${params}`, { tenantId }),
    refetchInterval: 30_000,
  });
}

export function useEvent(eventId: string) {
  const { tenantId } = useTenant();
  return useQuery({
    queryKey: ["event", tenantId, eventId],
    queryFn: () => request<SecurityEvent>(`/events/${encodeURIComponent(eventId)}`, { tenantId }),
  });
}

export function useAudit(enabled: boolean) {
  const { tenantId } = useTenant();
  return useQuery({
    queryKey: ["audit", tenantId],
    queryFn: () => request<AuditRecord[]>("/audit?limit=500", { tenantId }),
    enabled,
  });
}

export function useKitsuneStatus() {
  const { tenantId } = useTenant();
  return useQuery({
    queryKey: ["kitsune", tenantId],
    queryFn: () => request<KitsuneStatus>("/kitsune/status", { tenantId }),
    refetchInterval: 60_000,
  });
}

export function useKitsunePause() {
  const { tenantId } = useTenant();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { paused: boolean; reason: string | null }) =>
      request<void>("/kitsune/pause", { method: "PUT", tenantId, body }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["kitsune", tenantId] });
      void qc.invalidateQueries({ queryKey: ["audit", tenantId] });
    },
  });
}

export function useKitsuneSchedule() {
  const { tenantId } = useTenant();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { timezone: string; windows: KitsuneWindow[] }) =>
      request<void>("/kitsune/schedule", { method: "PUT", tenantId, body }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["kitsune", tenantId] });
      void qc.invalidateQueries({ queryKey: ["audit", tenantId] });
    },
  });
}

export function useFindings(eventId?: string, limit = 50) {
  const { tenantId } = useTenant();
  const qs = new URLSearchParams({ limit: String(limit) });
  if (eventId) qs.set("event_id", eventId);
  return useQuery({
    queryKey: ["findings", tenantId, eventId ?? null, limit],
    queryFn: () => request<KitsuneRun[]>(`/kitsune/findings?${qs}`, { tenantId }),
    refetchInterval: 60_000,
  });
}

export function useReviewFinding() {
  const { tenantId } = useTenant();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ runId, disposition, note }: { runId: string; disposition: KitsuneDisposition; note: string | null }) =>
      request<void>(`/kitsune/findings/${encodeURIComponent(runId)}/review`, {
        method: "PUT",
        tenantId,
        body: { disposition, note },
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["findings", tenantId] });
      void qc.invalidateQueries({ queryKey: ["audit", tenantId] });
    },
  });
}

export function useAccessGrants(enabled: boolean) {
  const { tenantId } = useTenant();
  return useQuery({
    queryKey: ["grants", tenantId],
    queryFn: () => request<AccessGrant[]>("/access-grants", { tenantId }),
    enabled,
    refetchInterval: 30_000,
  });
}

export function useRequestAccess() {
  const { tenantId } = useTenant();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { scope: GrantScope; reason: string; ticket_ref: string | null; duration_minutes: number }) =>
      request<AccessGrant>("/access-grants", { method: "POST", tenantId, body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["grants", tenantId] }),
  });
}

export type GrantAction = "approve" | "reject" | "revoke";

export function useGrantAction() {
  const { tenantId } = useTenant();
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, action, note }: { id: string; action: GrantAction; note: string | null }) =>
      request<AccessGrant>(`/access-grants/${encodeURIComponent(id)}/${action}`, { method: "POST", tenantId, body: { note } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["grants", tenantId] });
      void qc.invalidateQueries({ queryKey: ["me"] });
      void qc.invalidateQueries({ queryKey: ["audit", tenantId] });
    },
  });
}
