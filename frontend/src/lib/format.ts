import type { KitsuneState, Severity } from "../api/types";

/** An asset not heard from for this long is shown as "not reporting". */
export const STALE_AFTER_MS = 60 * 60_000;

export function isStale(lastSeen: string | null, now = Date.now()): boolean {
  return lastSeen === null || now - Date.parse(lastSeen) > STALE_AFTER_MS;
}

export function relativeTime(iso: string | null, now = Date.now()): string {
  if (!iso) return "never";
  const diff = now - Date.parse(iso);
  const future = diff < 0;
  const s = Math.abs(diff) / 1000;
  let text: string;
  if (s < 45) text = "less than a minute";
  else if (s < 90 * 60) text = `${Math.round(s / 60)} min`;
  else if (s < 36 * 3600) text = `${Math.round(s / 3600)} h`;
  else text = `${Math.round(s / 86400)} d`;
  if (text === "less than a minute") return future ? "in under a minute" : "just now";
  return future ? `in ${text}` : `${text} ago`;
}

export function dateTime(iso: string | null, timeZone?: string): string {
  if (!iso) return "–";
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    timeZone,
    timeZoneName: timeZone ? "short" : undefined,
  }).format(new Date(iso));
}

export function sinceHours(hours: number, now = Date.now()): string {
  return new Date(now - hours * 3600_000).toISOString();
}

export const severityLabel: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const kitsuneStateText: Record<KitsuneState, { label: string; explain: string }> = {
  active_analysis: {
    label: "Analysing",
    explain: "KITSUNE is inside an analysis window and reviewing queued telemetry.",
  },
  scheduled_break: {
    label: "On a scheduled break",
    explain: "Outside the analysis windows. New telemetry is queued for the next window.",
  },
  paused: {
    label: "Paused",
    explain: "An operator paused KITSUNE. Telemetry is queued until it is resumed.",
  },
  degraded: {
    label: "Degraded",
    explain: "The analysis provider is responding slowly or with errors. Results may be delayed.",
  },
  unavailable: {
    label: "Unavailable",
    explain: "No analysis provider is reachable or configured. No AI analysis is happening.",
  },
};

const ROLE_NAMES: Record<string, string> = {
  tenant_admin: "Tenant admin",
  tenant_security_operator: "Security operator",
  tenant_viewer: "Viewer",
  ehs_soc_manager: "EHS SOC manager",
  ehs_soc_analyst: "EHS SOC analyst",
  ehs_support_engineer: "EHS support engineer",
};

export function roleName(role: string): string {
  return ROLE_NAMES[role] ?? role.replace(/_/g, " ");
}

export const DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/** "Mon–Fri", "Mon, Wed, Sat", "Every day" */
export function dayRange(days: number[]): string {
  const d = [...new Set(days)].sort((a, b) => a - b);
  if (d.length === 7) return "Every day";
  const contiguous = d.length > 2 && d.every((v, i) => i === 0 || v === d[i - 1]! + 1);
  if (contiguous) return `${DAY_NAMES[d[0]!]}–${DAY_NAMES[d[d.length - 1]!]}`;
  return d.map((i) => DAY_NAMES[i]).join(", ");
}
