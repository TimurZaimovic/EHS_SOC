/**
 * Sample data for `npm run demo` (dev server only). Fictional tenants and hosts.
 * Loaded with a dynamic import behind import.meta.env.DEV, so it is not part of
 * production builds.
 */
import { ApiError, type Transport } from "./client";
import type {
  AccessGrant,
  Asset,
  AuditRecord,
  KitsuneDisposition,
  KitsuneRun,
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
  "events:read", "audit:read", "kitsune:read", "kitsune:review", "kitsune:control", "access:approve",
];
const ANALYST: Permission[] = ["sites:read", "assets:read", "events:read", "kitsune:read", "kitsune:review"];
// Support engineer holding an approved "view" grant (role permissions + grant scope).
const ENGINEER_WITH_GRANT: Permission[] = ["sites:read", "assets:read", "access:request", "events:read", "kitsune:read", "enrollment:read"];

const T_ALPHA = "01JDEMOTENANTALPHA00000000";
const T_BETA = "01JDEMOTENANTBETA000000000";
const T_GAMMA = "01JDEMOTENANTGAMMA00000000";

const me: Me = {
  id: "01JDEMOUSER000000000000000",
  email: "amra.hodzic@ehs.example",
  display_name: "Amra Hodžić",
  platform_role: null,
  memberships: [
    { tenant_id: T_BETA, tenant_name: "Clinic Beta", roles: ["ehs_soc_analyst"], permissions: ANALYST },
    { tenant_id: T_GAMMA, tenant_name: "Clinic Gamma", roles: ["ehs_support_engineer"], permissions: ENGINEER_WITH_GRANT,
      access_grant: { id: "01JDEMOGRANTGAMMA000000000", scope: "view", expires_at: new Date(Date.now() + 47 * 60_000).toISOString() } },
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
  [T_GAMMA]: [
    { id: "S-GAMMA-HQ", name: "Clinic", timezone: "Europe/Sarajevo", location_label: null, status: "active" },
  ],
};

function asset(id: string, site: string, type: string, host: string, os: string, ver: string, crit: string, seenMin: number | null): Asset {
  return {
    id, site_id: site, asset_type: type, hostname: host, os_name: os, os_version: ver,
    criticality: crit, status: "active", last_seen: seenMin === null ? null : ago(seenMin),
    agent_status: seenMin === null ? "enrolled" : seenMin > 10 ? "disconnected" : "active",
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
  [T_GAMMA]: [
    asset("G1", "S-GAMMA-HQ", "server", "gamma-app01", "Ubuntu", "24.04", "high", 25),
  ],
};

let seq = 0;
function ev(tenant: string, min: number, sev: Severity, cat: string, title: string, assetId: string | null,
  src: "wazuh" | "suricata" | "firebox" | "platform", rule: string, ips?: [string, string]): SecurityEvent {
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
    raw_reference: src === "platform" ? `ehs-platform://agent-health/${assetId}` : `wazuh-alerts-4.x-2026.12.09/${seq.toString(16).padStart(8, "0")}`,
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
    ev(T_ALPHA, 2 * 60 + 4, "medium", "platform", "Monitoring agent stopped reporting (no contact for over 10 min)", "A6", "platform", "ehs-agent-offline"),
    ev(T_ALPHA, 260, "medium", "network", "SMB traffic to internet", "A6", "suricata", "2100011", ["10.20.6.14", "52.10.4.2"]),
    ev(T_ALPHA, 400, "low", "authentication", "User account unlocked", "A1", "wazuh", "60118"),
    ev(T_ALPHA, 30 * 60 - 10, "high", "platform", "Monitoring agent stopped reporting (no contact for over 10 min)", "A8", "platform", "ehs-agent-offline"),
    ev(T_ALPHA, 30 * 60, "high", "integrity", "Critical system file modified", "A8", "wazuh", "550"),
    ev(T_ALPHA, 50 * 60, "low", "system", "Package installed", "A3", "wazuh", "2902"),
  ],
  [T_BETA]: [
    ev(T_BETA, 15, "medium", "authentication", "Multiple failed logons for one account", "B1", "wazuh", "60122"),
    ev(T_BETA, 300, "low", "system", "Windows service installed", "B2", "wazuh", "61138"),
  ],
  [T_GAMMA]: [
    ev(T_GAMMA, 14, "medium", "platform", "Monitoring agent stopped reporting (no contact for over 10 min)", "G1", "platform", "ehs-agent-offline"),
  ],
};

function finding(tenant: string, eventIdx: number, minAgo: number, f: {
  summary: string; sev: Severity; facts: [string, number[]][]; hyp?: [string, "low" | "medium" | "high", number[]];
  rec?: [string, string]; disposition?: KitsuneDisposition;
}): KitsuneRun {
  const evs = events[tenant]!;
  const id = (i: number) => evs[i]!.event_id;
  return {
    id: `01JDEMORUN${String(eventIdx).padStart(16, "0")}`,
    status: "succeeded", model_provider: "mock", model_id: "mock-deterministic-1",
    prompt_template_version: "kitsune-triage-v1", input_refs: [id(eventIdx)],
    output: {
      summary: f.summary, assessed_severity: f.sev,
      facts: f.facts.map(([statement, ev]) => ({ statement, evidence: ev.map(id) })),
      hypotheses: f.hyp ? [{ statement: f.hyp[0], confidence: f.hyp[1], evidence: f.hyp[2].map(id) }] : [],
      recommendations: f.rec ? [{ action: f.rec[0], rationale: f.rec[1] }] : [],
    },
    tool_calls: [
      { n: 1, tool: "get_event", outcome: "ok" }, { n: 2, tool: "get_asset", outcome: "ok" },
      { n: 3, tool: "recent_events_for_asset", outcome: "ok" },
    ],
    started_at: ago(minAgo + 0.1), finished_at: ago(minAgo),
    disposition: f.disposition ?? null, disposition_by: f.disposition ? me.id : null,
    disposition_at: f.disposition ? ago(minAgo - 5) : null,
  };
}

const findings: Record<string, KitsuneRun[]> = {
  [T_ALPHA]: [
    finding(T_ALPHA, 0, 2, {
      summary: "Known ransomware file hash detected on alpha-reception-03. Generated by the test provider; no AI model was used.",
      sev: "critical",
      facts: [["Known ransomware file hash detected was detected on alpha-reception-03 (source wazuh, rule 87105, severity critical).", [0]]],
      rec: ["Isolate alpha-reception-03 from the network and start the malware response procedure.", "A matching hash means the file is known ransomware, not a lookalike."],
    }),
    finding(T_ALPHA, 1, 6, {
      summary: "Multiple failed logons for one account on alpha-dc01. 1 related event on the same host in the last 24 hours. Generated by the test provider; no AI model was used.",
      sev: "high",
      facts: [
        ["Multiple failed logons for one account was detected on alpha-dc01 (source wazuh, rule 60122, severity high).", [1]],
        ["alpha-dc01 had 1 other event in the last 24 hours (1 authentication).", [12]],
        ["Address 10.20.4.31 appears in 1 other event in the last 24 hours.", [6]],
      ],
      hyp: ["Someone may be trying to guess a password for this account or host.", "medium", [1, 12]],
      rec: ["Check whether the source address is expected, and whether any logon succeeded afterwards.", "Separates expected activity from a real problem before anyone acts."],
      disposition: "escalated",
    }),
    finding(T_ALPHA, 2, 9, {
      summary: "ET SCAN Possible Nmap scan on ehs-soc-02. Generated by the test provider; no AI model was used.",
      sev: "high",
      facts: [["ET SCAN Possible Nmap scan was detected on ehs-soc-02 (source suricata, rule 2009582, severity high).", [2]]],
      hyp: ["This may be reconnaissance or unwanted traffic to or from this host.", "low", [2]],
      rec: ["Confirm whether the traffic is expected for this host; block the address at the firewall if not.", "Separates expected activity from a real problem before anyone acts."],
    }),
  ],
  [T_BETA]: [],
  [T_GAMMA]: [],
};

const defaultWindows: KitsuneWindow[] = [
  { days: [0, 1, 2, 3, 4], start: "08:00", end: "12:00" },
  { days: [0, 1, 2, 3, 4], start: "13:00", end: "17:00" },
];
const kitsune: Record<string, { timezone: string; windows: KitsuneWindow[]; paused: boolean; reason: string | null }> = {
  [T_ALPHA]: { timezone: "Europe/Sarajevo", windows: defaultWindows, paused: false, reason: null },
  [T_BETA]: { timezone: "Europe/Sarajevo", windows: defaultWindows, paused: true, reason: "Provider review in progress" },
  [T_GAMMA]: { timezone: "Europe/Sarajevo", windows: defaultWindows, paused: false, reason: null },
};

const audit: Record<string, AuditRecord[]> = {
  [T_ALPHA]: [
    { id: "AU3", actor_type: "user", actor_id: me.id, action: "site.create", target_type: "site", target_id: "S-ALPHA-LAB", outcome: "success", reason: null, correlation_id: "c-01", occurred_at: ago(60 * 26) },
    { id: "AU2", actor_type: "system", actor_id: "enrollment", action: "agent.enroll", target_type: "agent", target_id: "A7", outcome: "success", reason: null, correlation_id: "c-02", occurred_at: ago(60 * 27) },
    { id: "AU1", actor_type: "user", actor_id: "01JPLATFORMADMIN0000000000", action: "tenant.provisioned", target_type: "tenant", target_id: T_ALPHA, outcome: "success", reason: null, correlation_id: "c-03", occurred_at: ago(60 * 48) },
  ],
  [T_BETA]: [],
  [T_GAMMA]: [],
};

function grant(id: string, who: string, name: string, state: AccessGrant["state"], minAgo: number, extra: Partial<AccessGrant> = {}): AccessGrant {
  return {
    id, grantee_user_id: who, grantee_name: name, scope: "view", duration_minutes: 120, status: state === "active" ? "approved" : state,
    state, reason: "", ticket_ref: null, requested_at: ago(minAgo), decided_by: null, decided_at: null, decision_note: null,
    starts_at: null, expires_at: null, revoked_by: null, revoked_at: null, ...extra,
  };
}

const grants: Record<string, AccessGrant[]> = {
  [T_ALPHA]: [
    grant("01JDEMOGRANTALPHA100000000", "01JDEMOENGINEERKENAN000000", "Kenan Begić", "requested", 8, {
      reason: "Agent on alpha-er-ws07 stopped reporting two hours ago; need to check its recent events before the site visit.",
      ticket_ref: "SUP-1187", duration_minutes: 120,
    }),
    grant("01JDEMOGRANTALPHA000000000", "01JDEMOENGINEERKENAN000000", "Kenan Begić", "expired", 60 * 50, {
      reason: "Enrol the two new laboratory workstations.", scope: "enrollment", duration_minutes: 240, ticket_ref: "SUP-1102",
      decided_by: me.id, decided_at: ago(60 * 49.9), starts_at: ago(60 * 49.9), expires_at: ago(60 * 45.9),
    }),
  ],
  [T_BETA]: [],
  [T_GAMMA]: [
    grant("01JDEMOGRANTGAMMA000000000", me.id, me.display_name ?? "You", "active", 80, {
      reason: "Investigating the offline agent on gamma-app01 at the clinic's request.", ticket_ref: "SUP-1190",
      decided_by: "01JDEMOGAMMAADMIN000000000", decided_at: ago(73), starts_at: ago(73), expires_at: new Date(Date.now() + 47 * 60_000).toISOString(),
      decision_note: "Fine, until the end of the morning.",
    }),
  ],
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

const handle: Transport = async (path, { method = "GET", tenantId, body }) => {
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
    return events[t]!
      .filter((e) => (!sev || e.severity === sev) && (!since || e.event_time >= since))
      .sort((a, b) => b.event_time.localeCompare(a.event_time))
      .slice(0, limit);
  }
  if (p.startsWith("/events/")) {
    need("events:read");
    const e = events[t]!.find((x) => x.event_id === decodeURIComponent(p.slice(8)));
    if (!e) throw new ApiError(404, "Not found");
    return e;
  }
  if (p === "/audit") return need("audit:read"), audit[t];
  if (p === "/access-grants" && method === "GET") {
    if (!m.permissions.some((x) => x === "access:approve" || x === "access:request" || x === "audit:read")) throw new ApiError(403, "Not permitted");
    return m.permissions.includes("access:approve") || m.permissions.includes("audit:read")
      ? grants[t]
      : grants[t]!.filter((g) => g.grantee_user_id === me.id);
  }
  if (p === "/access-grants" && method === "POST") {
    need("access:request");
    const b = body as { scope: AccessGrant["scope"]; reason: string; ticket_ref: string | null; duration_minutes: number };
    const g = grant(`01JDEMOGRANT${Date.now()}`.slice(0, 26), me.id, me.display_name ?? "You", "requested", 0, b);
    grants[t]!.unshift(g);
    return g;
  }
  const ga = p.match(/^\/access-grants\/([^/]+)\/(approve|reject|revoke)$/);
  if (ga && method === "POST") {
    const g = grants[t]!.find((x) => x.id === decodeURIComponent(ga[1]!));
    if (!g) throw new ApiError(404, "Not found");
    const note = (body as { note: string | null }).note;
    const now = new Date().toISOString();
    if (ga[2] === "approve" && g.state === "requested") {
      need("access:approve");
      Object.assign(g, { state: "active", status: "approved", decided_by: me.id, decided_at: now, decision_note: note,
        starts_at: now, expires_at: new Date(Date.now() + g.duration_minutes * 60_000).toISOString() });
    } else if (ga[2] === "reject" && g.state === "requested") {
      need("access:approve");
      Object.assign(g, { state: "rejected", status: "rejected", decided_by: me.id, decided_at: now, decision_note: note });
    } else if (ga[2] === "revoke" && (g.state === "active" || g.state === "requested")) {
      const ended = g.state === "active";
      Object.assign(g, { state: ended ? "revoked" : "cancelled", status: ended ? "revoked" : "cancelled", revoked_by: me.id, revoked_at: now });
      if (ended) {
        const mm = me.memberships.find((x) => x.access_grant?.id === g.id);
        if (mm) { mm.access_grant = null; mm.permissions = ["sites:read", "assets:read", "access:request"]; }
      }
    } else throw new ApiError(409, `This grant is ${g.state}`);
    audit[t]?.unshift({ id: `AU${Date.now()}`, actor_type: "user", actor_id: me.id, action: `access_grant.${ga[2]}`, target_type: "access_grant",
      target_id: g.id, outcome: "success", reason: note, correlation_id: crypto.randomUUID(), occurred_at: now });
    return g;
  }
  if (p === "/kitsune/status") return need("kitsune:read"), kitsuneStatus(t);
  if (p === "/kitsune/findings") {
    need("kitsune:read");
    const ev = url.searchParams.get("event_id");
    return findings[t]!.filter((r) => !ev || r.input_refs.includes(ev));
  }
  const review = p.match(/^\/kitsune\/findings\/([^/]+)\/review$/);
  if (review && method === "PUT") {
    need("kitsune:review");
    const run = findings[t]!.find((r) => r.id === decodeURIComponent(review[1]!));
    if (!run) throw new ApiError(404, "Not found");
    const b = body as { disposition: KitsuneDisposition; note: string | null };
    Object.assign(run, { disposition: b.disposition, disposition_by: me.id, disposition_at: new Date().toISOString() });
    audit[t]!.unshift({
      id: `AU${Date.now()}`, actor_type: "user", actor_id: me.id, action: "kitsune.finding.review", target_type: "kitsune_run",
      target_id: run.id, outcome: "success", reason: b.note, correlation_id: crypto.randomUUID(), occurred_at: new Date().toISOString(),
    });
    return undefined;
  }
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

// Like a real API, every answer is a fresh copy: the page must never share objects with the "server".
export const demoTransport: Transport = async (path, opts) => {
  const result = await handle(path, opts);
  return result === undefined ? undefined : structuredClone(result);
};

export const demoUser = { name: me.display_name ?? "Demo user" };
