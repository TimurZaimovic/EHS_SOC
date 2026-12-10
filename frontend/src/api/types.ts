// Mirrors backend/app/api/schemas.py. Keep in step with the API.

export type Severity = "critical" | "high" | "medium" | "low";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export type Permission =
  | "sites:read"
  | "sites:write"
  | "assets:read"
  | "enrollment:read"
  | "enrollment:write"
  | "events:read"
  | "audit:read"
  | "kitsune:read"
  | "kitsune:review"
  | "kitsune:control";

export interface Membership {
  tenant_id: string;
  tenant_name: string;
  roles: string[];
  permissions: Permission[];
}

export interface Me {
  id: string;
  email: string | null;
  display_name: string | null;
  platform_role: string | null;
  memberships: Membership[];
}

export interface Site {
  id: string;
  name: string;
  timezone: string;
  location_label: string | null;
  status: string;
}

export interface Asset {
  id: string;
  site_id: string;
  asset_type: string;
  hostname: string;
  os_name: string | null;
  os_version: string | null;
  criticality: string;
  status: string;
  last_seen: string | null;
}

export interface SecurityEvent {
  event_id: string;
  site_id: string;
  asset_id: string | null;
  source_type: string;
  event_time: string;
  ingest_time: string;
  category: string;
  severity: Severity;
  original_severity: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  rule_id: string | null;
  title: string | null;
  raw_reference: string;
  schema_version: string;
}

export interface AuditRecord {
  id: string;
  actor_type: string;
  actor_id: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: string;
  reason: string | null;
  correlation_id: string | null;
  occurred_at: string;
}

export type KitsuneState =
  | "active_analysis"
  | "scheduled_break"
  | "paused"
  | "degraded"
  | "unavailable";

/** days: 0 = Monday ... 6 = Sunday; start/end "HH:MM" in the schedule's timezone. */
export interface KitsuneWindow {
  days: number[];
  start: string;
  end: string;
}

export interface KitsuneStatus {
  state: KitsuneState;
  provider: string;
  last_successful_analysis: string | null;
  next_scheduled_analysis: string | null;
  queue_size: number;
  timezone: string;
  windows: KitsuneWindow[];
  paused: boolean;
  paused_reason: string | null;
  note: string;
}
