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
  | "kitsune:control"
  | "access:request"
  | "access:approve";

export interface Membership {
  tenant_id: string;
  tenant_name: string;
  roles: string[];
  permissions: Permission[];
  /** Set while the user holds approved, unexpired support access in this tenant. */
  access_grant?: { id: string; scope: GrantScope; expires_at: string } | null;
}

export type GrantScope = "view" | "enrollment";
export type GrantState = "requested" | "active" | "expired" | "rejected" | "revoked" | "cancelled";

export interface AccessGrant {
  id: string;
  grantee_user_id: string;
  grantee_name: string | null;
  scope: GrantScope;
  reason: string;
  ticket_ref: string | null;
  duration_minutes: number;
  status: string;
  state: GrantState;
  requested_at: string;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string | null;
  starts_at: string | null;
  expires_at: string | null;
  revoked_by: string | null;
  revoked_at: string | null;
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
  /** Monitoring agent: enrolled (not connected yet), active, disconnected, or null (none). */
  agent_status: AgentStatus | null;
}

export type AgentStatus = "enrolled" | "active" | "disconnected";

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

/** Output of one KITSUNE run. Every fact and hypothesis cites the events it rests on. */
export interface KitsuneFinding {
  summary: string;
  assessed_severity: Severity;
  facts: { statement: string; evidence: string[] }[];
  hypotheses: { statement: string; confidence: "low" | "medium" | "high"; evidence: string[] }[];
  recommendations: { action: string; rationale: string }[];
}

export type KitsuneDisposition = "accepted" | "rejected" | "escalated";

export interface KitsuneRun {
  id: string;
  status: "running" | "succeeded" | "failed" | "rejected_output";
  model_provider: string;
  model_id: string;
  prompt_template_version: string;
  input_refs: string[];
  output: KitsuneFinding | { errors: string[] } | null;
  tool_calls: { n: number; tool: string; outcome: "ok" | "refused" }[];
  started_at: string;
  finished_at: string | null;
  disposition: KitsuneDisposition | null;
  disposition_by: string | null;
  disposition_at: string | null;
}

export function isFinding(o: KitsuneRun["output"]): o is KitsuneFinding {
  return !!o && "facts" in o;
}
