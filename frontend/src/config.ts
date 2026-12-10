/**
 * Runtime settings. In a container they come from /config.json, which nginx writes at
 * start-up from environment variables, so one build serves every environment. The dev
 * server has no /config.json and falls back to the VITE_* build settings.
 */
export interface RuntimeConfig {
  oidcAuthority: string;
  oidcClientId: string;
  apiBase: string;
}

let current: RuntimeConfig | null = null;

export function buildDefaults(): RuntimeConfig {
  return {
    oidcAuthority: import.meta.env.VITE_OIDC_AUTHORITY ?? "http://localhost:8080/realms/ehs",
    oidcClientId: import.meta.env.VITE_OIDC_CLIENT_ID ?? "ehs-portal",
    apiBase: import.meta.env.VITE_API_BASE ?? "/api/v1",
  };
}

function isUrl(v: unknown): v is string {
  if (typeof v !== "string") return false;
  try {
    const u = new URL(v);
    return u.protocol === "https:" || (u.protocol === "http:" && ["localhost", "127.0.0.1"].includes(u.hostname));
  } catch {
    return false;
  }
}

/** Takes only well-formed values from the server; anything else keeps its default. */
export function mergeConfig(defaults: RuntimeConfig, raw: unknown): RuntimeConfig {
  if (!raw || typeof raw !== "object") return defaults;
  const r = raw as Record<string, unknown>;
  return {
    oidcAuthority: isUrl(r.oidcAuthority) ? r.oidcAuthority : defaults.oidcAuthority,
    oidcClientId:
      typeof r.oidcClientId === "string" && /^[\w.-]{1,64}$/.test(r.oidcClientId) ? r.oidcClientId : defaults.oidcClientId,
    apiBase:
      typeof r.apiBase === "string" && r.apiBase.startsWith("/") && !r.apiBase.startsWith("//") ? r.apiBase : defaults.apiBase,
  };
}

export async function loadConfig(fetchImpl: typeof fetch = fetch.bind(globalThis)): Promise<RuntimeConfig> {
  const defaults = buildDefaults();
  try {
    const res = await fetchImpl("/config.json", { cache: "no-store", credentials: "omit" });
    // The dev server answers unknown paths with index.html, so check the type.
    if (res.ok && (res.headers.get("content-type") ?? "").includes("application/json")) {
      current = mergeConfig(defaults, await res.json());
      return current;
    }
  } catch {
    /* fall through to defaults */
  }
  current = defaults;
  return current;
}

export function config(): RuntimeConfig {
  return current ?? buildDefaults();
}
