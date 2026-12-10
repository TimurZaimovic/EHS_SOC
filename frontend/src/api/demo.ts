/**
 * Sample data for `npm run demo` (dev server only). Fictional tenants and hosts.
 * Loaded with a dynamic import behind import.meta.env.DEV, so it is not part of
 * production builds.
 */
import { ApiError, type Transport } from "./client";
import type {
  Asset,
  AuditRecord,
  KitsuneStatus,
  KitsuneWindow,
  Me,
  Permission,
  SecurityEvent,
  Severity,
  Site,
} from "./types";

const ADMIN: Permission[] = [
  "sites:read", "sites:write", "assets:read", "enrollment:read", "enrollment:write",
  "events:read", "audit:read", "kitsune:read", "kitsune:review", "kitsune:control",
];
const ANALYST: Permission[] = ["sites:read", "assets:read", "events:read", "kitsune:read", "kitsune:review"];

const T_ALPHA = "01JDEMOTENANTALPHA00000000";
const T_BETA = "01JDEMOTENANTBETA000000000";

const me: Me = {
  id: "01JDEMOUSER000000000000000",
  email: "amra.hodzic@ehs.example",
  display_name: "Amra Hodžić",
  platform_role: null,
  memberships: [
    { tenant_id: T_BETA, tenant_name: "Clinic Beta", roles: ["ehs_soc_analyst"], permissions: ANALYST },
    { tenant_id: T_ALPHA, tenant_name: "Hospital Alpha", roles: ["tenant_admin"], permissions: ADMIN },
  ],
};

const now = Date.now();
const ago = (min: number) => new Date(now - min * 60_000).toISOString();

const sites: Record<string, Site[]> = {
  [T_ALPHA]: [
    { id: "S-ALPHA-MAIN", name: "Main campus", timezone: "Europe/Sarajevo", location_label: "Building A", status: "active" },
    { id: "S-ALPHA-LAB", name: "Laboratory", timezone: "Europe/Sarajevo", location_label: "Building C", status: "active" },
  ],
  [T_BETA]: [
    { id: "S-BETA-HQ", name: "Clinic", timezone: "Europe/Sarajevo", location_label: null, status: "active" },
  ],
};

function asset(id: string, site: string, type: string, host: string, os: string, ver: string, crit: string, seenMin: number | null): Asset {
  return {
    id, site_id: site, asset_type: type, hostname: host, os_name: os, os_version: ver,
    criticality: crit, status: "active", last_seen: seenMin === null ? null : ago(seenMin),
  };
}

const assets: Record<string, Asset[]> = {
  [T_ALPHA]: [
    asset("A1", "S-ALPHA-MAIN", "server", "alpha-dc01", "Windows Server", "2022", "high", 1),
    asset("A2", "S-ALPHA-MAIN", "server", "alpha-dc02", "Windows Server", "2022", "high", 2),
    asset("A3", "S-ALPHA-MAIN", "server", "alpha-pacs01", "Ubuntu", "24.04", "high", 3),
    asset("A4", "S-ALPHA-MAIN", "server", "alpha-file01", "Windows Server", "2019", "normal", 4),
    asset("A5", "S-ALPHA-MAIN", "endpoint", "alpha-reception-03", "Windows", "11 24H2", "normal", 6),
    asset("A6", "S-ALPHA-MAIN", "endpoint", "alpha-er-ws07", "Windows", "11 24H2", "normal", 2 * 60 + 14),
    asset("A7", "S-ALPHA-LAB", "endpoint", "alpha-lab-ws02", "Windows", "10 22H2", "normal", 2),
    asset("A8", "S-ALPHA-LAB", "server", "alpha-lis01", "Ubuntu", "22.04", "high", 31 * 60),
    asset("A9", "S-ALPHA-MAIN", "server", "ehs-soc-02", "Ubuntu", "24.04", "normal", 1),
    asset("A10", "S-ALPHA-LAB", "endpoint", "alpha-lab-ws05", "Windows", "11 24H2", "low", null),
  ],
  [T_BETA]: [
    asset("B1", "S-BETA-HQ", "server", "beta-dc01", "Windows Server", "2022", "high", 1),
    asset("B2", "S-BETA-HQ", "endpoint", "beta-desk-01", "Windows", "11 24H2", "normal", 5),
  ],
};

let seq = 0;
function ev(tenant: string, min: number, sev: Severity, cat: string, title: string, assetId: string | null,
  src: "wazuh" | "suricata" | "firebox", rule: string, ips?: [string, string]): SecurityEvent {
  seq += 1;
  const a = assetId ? assets[tenant]!.find((x) => x.id === assetId) : undefined;
  return {
    event_id: `01JDEMOEVENT${String(seq).padStart(14, "0")}`,
    site_id: a?.site_id ?? sites[tenant]![0]!.id,
    asset_id: assetId,
    source_type: src,
    event_time: ago(min),
    ingest_time: ago(min - 0.2),
    category: cat,
    severity: sev,
    original_severity: src === "wazuh" ? String({ critical: 13, high: 10, medium: 7, low: 3 }[sev]) : null,
    src_ip: ips?.[0] ?? null,
    dst_ip: ips?.[1] ?? null,
    rule_id: rule,
    title,
    raw_reference: `wazuh-alerts-4.x-2026.12.09/${seq.toString(16).padStart(8, "0")}`,
    schema_version: "1.0",
  };
}

const events: Record<string, SecurityEvent[]> = {
  [T_ALPHA]: [
    ev(T_ALPHA, 4, "critical", "malware", "Known ransomware file hash detected", "A5", "wazuh", "87105"),
    ev(T_ALPHA, 9, "high", "authentication", "Multiple failed logons for one account", "A1", "wazuh", "60122", ["10.20.4.31", "10.10.1.5"]),
    ev(T_ALPHA, 12, "high", "network", "ET SCAN Possible Nmap scan", "A9", "suricata", "2009582", ["10.20.7.80", "10.10.1.0"]),
    ev(T_ALPHA, 26, "medium", "authentication", "Logon outside working hours", "A4", "wazuh", "60106"),
    ev(T_ALPHA, 41, "medium", "policy", "Audit policy changed", "A2", "wazuh", "60112"),
    ev(T_ALPHA, 58, "low", "system", "Windows service installed", "A7", "wazuh", "61138"),
    ev(T_ALPHA, 73, "high", "network", "Blocked outbound connection to known C2 address", null, "firebox", "FBX-3000-0150", ["10.20.4.31", "185.220.101.4"]),
    ev(T_ALPHA, 95, "low", "authentication", "Successful sudo to root", "A3", "wazuh", "5402"),
    ev(T_ALPHA, 130, "medium", "vulnerability", "CVE-2025-29927 present on host", "A3", "wazuh", "23505"),
    ev(T_ALPHA, 190, "low", "system", "Agent restarted", "A6", "wazuh", "506"),
    ev(T_ALPHA, 260, "medium", "network", "SMB traffic to internet", "A6", "suricata", "2100011", ["10.20.6.14", "52.10.4.2"]),
    ev(T_ALPHA, 400, "low", "authentication", "User account unlocked", "A1", "wazuh", "60118"),
    ev(T_ALPHA, 30 * 60, "high", "integrity", "Critical system file modified", "A8", "wazuh", "550"),
    ev(T_ALPHA, 50 * 60, "low", "system", "Package installed", "A3", "wazuh", "2902"),
  ],
  [T_BETA]: [
    ev(T_BETA, 15, "medium", "authentication", "Multiple failed logons for one account", "B1", "wazuh", "60122"),
    ev(T_BETA, 300, "low", "system", "Windows service installed", "B2", "wazuh", "61138"),
  ],
};

const defaultWindows: KitsuneWindow[] = [
  { days: [0, 1, 2, 3, 4], start: "08:00", end: "12:00" },
  { days: [0, 1, 2, 3, 4], start: "13:00", end: "17:00" },
];
const kitsune: Record<string, { timezone: string; windows: KitsuneWindow[]; paused: boolean; reason: string | null }> = {
  [T_ALPHA]: { timezone: "Europe/Sarajevo", windows: defaultWindows, paused: false, reason: null },
  [T_BETA]: { timezone: "Europe/Sarajevo", windows: defaultWindows, paused: true, reason: "Provider review in progress" },
};

const audit: Record<string, AuditRecord[]> = {
  [T_ALPHA]: [
    { id: "AU3", actor_type: "user", actor_id: me.id, action: "site.create", target_type: "site", target_id: "S-ALPHA-LAB", outcome: "success", reason: null, correlation_id: "c-01", occurred_at: ago(60 * 26) },
    { id: "AU2", actor_type: "system", actor_id: "enrollment", action: "agent.enroll", target_type: "agent", target_id: "A7", outcome: "success", reason: null, correlation_id: "c-02", occurred_at: ago(60 * 27) },
    { id: "AU1", actor_type: "user", actor_id: "01JPLATFORMADMIN0000000000", action: "tenant.provisioned", target_type: "tenant", target_id: T_ALPHA, outcome: "success", reason: null, correlation_id: "c-03", occurred_at: ago(60 * 48) },
  ],
  [T_BETA]: [],
};

/** Mirrors backend/app/kitsune/schedule.py closely enough for a demo. */
function kitsuneStatus(tenant: string): KitsuneStatus {
  const k = kitsune[tenant]!;
  const fmt = new Intl.DateTimeFormat("en-GB", { timeZone: k.timezone, weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const parts = Object.fromEntries(fmt.formatToParts(new Date()).map((p) => [p.type, p.value]));
  const day = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].indexOf(parts.weekday ?? "");
  const hm = `${parts.hour}:${parts.minute}`;
  const inWindow = k.windows.some((w) => w.days.includes(day) && w.start <= hm && hm < w.end);
  const state = k.paused ? "paused" : inWindow ? "active_analysis" : "scheduled_break";
  return {
    state,
    provider: "mock",
    last_successful_analysis: tenant === T_ALPHA ? ago(38) : null,
    next_scheduled_analysis: k.paused ? null : new Date(now + 47 * 60_000).toISOString(),
    queue_size: tenant === T_ALPHA ? 6 : 0,
    timezone: k.timezone,
    windows: k.windows,
    paused: k.paused,
    paused_reason: k.reason,
    note: "KITSUNE analyses telemetry during scheduled windows. Detection and alerting run continuously and do not depend on KITSUNE.",
  };
}

function record(tenant: string, action: string, reason: string | null) {
  audit[tenant]!.unshift({
    id: `AU${Date.now()}`, actor_type: "user", actor_id: me.id, action, target_type: "kitsune_schedule",
    target_id: tenant, outcome: "success", reason, correlation_id: crypto.randomUUID(), occurred_at: new Date().toISOString(),
  });
}

export const demoTransport: Transport = async (path, { method = "GET", tenantId, body }) => {
  await new Promise((r) => setTimeout(r, 150));
  const url = new URL(path, "http://demo");
  const p = url.pathname;
  if (p === "/me") return me;
  const m = me.memberships.find((x) => x.tenant_id === tenantId);
  if (!m) throw new ApiError(403, "No tenant access");
  const t = m.tenant_id;
  const need = (perm: Permission) => {
    if (!m.permissions.includes(perm)) throw new ApiError(403, "Not permitted");
  };

  if (p === "/sites") return need("sites:read"), sites[t];
  if (p === "/assets") {
    need("assets:read");
    const site = url.searchParams.get("site_id");
    return assets[t]!.filter((a) => !site || a.site_id === site);
  }
  if (p.startsWith("/assets/")) {
    need("assets:read");
    const a = assets[t]!.find((x) => x.id === decodeURIComponent(p.slice(8)));
    if (!a) throw new ApiError(404, "Not found");
    return a;
  }
  if (p === "/events") {
    need("events:read");
    const sev = url.searchParams.get("severity");
    const since = url.searchParams.get("since");
    const limit = Number(url.searchParams.get("limit") ?? 100);
    return events[t]!.filter((e) => (!sev || e.severity === sev) && (!since || e.event_time >= since)).slice(0, limit);
  }
  if (p.startsWith("/events/")) {
    need("events:read");
    const e = events[t]!.find((x) => x.event_id === decodeURIComponent(p.slice(8)));
    if (!e) throw new ApiError(404, "Not found");
    return e;
  }
  if (p === "/audit") return need("audit:read"), audit[t];
  if (p === "/kitsune/status") return need("kitsune:read"), kitsuneStatus(t);
  if (p === "/kitsune/pause" && method === "PUT") {
    need("kitsune:control");
    const b = body as { paused: boolean; reason: string | null };
    kitsune[t]!.paused = b.paused;
    kitsune[t]!.reason = b.reason;
    record(t, b.paused ? "kitsune.pause" : "kitsune.resume", b.reason);
    return undefined;
  }
  if (p === "/kitsune/schedule" && method === "PUT") {
    need("kitsune:control");
    const b = body as { timezone: string; windows: KitsuneWindow[] };
    kitsune[t]!.timezone = b.timezone;
    kitsune[t]!.windows = b.windows;
    record(t, "kitsune.schedule.update", null);
    return undefined;
  }
  throw new ApiError(404, "Not found");
};

export const demoUser = { name: me.display_name ?? "Demo user" };
