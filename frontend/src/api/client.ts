/**
 * API transport. Adds the bearer token, the selected tenant and a correlation id to
 * every call. The tenant header only *selects* among the caller's memberships; the API
 * decides what the caller may see.
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
  ) {
    super(`${status}: ${detail}`);
    this.name = "ApiError";
  }

  get isMfaRequired(): boolean {
    return this.status === 403 && /mfa required/i.test(this.detail);
  }
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE";
  tenantId?: string | null;
  body?: unknown;
  signal?: AbortSignal;
}

export type Transport = (path: string, opts: RequestOptions) => Promise<unknown>;

interface HttpTransportDeps {
  baseUrl: string;
  getAccessToken: () => Promise<string | null>;
  onUnauthorized: () => void;
  fetchImpl?: typeof fetch;
}

export function correlationId(): string {
  return globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

async function readDetail(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { detail?: unknown };
    if (typeof body.detail === "string") return body.detail;
    if (Array.isArray(body.detail)) {
      // FastAPI validation errors: [{loc, msg}, ...]
      return body.detail
        .map((d: { msg?: string }) => d.msg)
        .filter(Boolean)
        .join("; ");
    }
  } catch {
    /* not JSON */
  }
  return res.statusText || "Request failed";
}

export function createHttpTransport(deps: HttpTransportDeps): Transport {
  const doFetch = deps.fetchImpl ?? fetch.bind(globalThis);
  return async (path, { method = "GET", tenantId, body, signal }) => {
    const token = await deps.getAccessToken();
    if (!token) {
      deps.onUnauthorized();
      throw new ApiError(401, "Not signed in");
    }
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      "X-Correlation-ID": correlationId(),
    };
    if (tenantId) headers["X-EHS-Tenant"] = tenantId;
    if (body !== undefined) headers["Content-Type"] = "application/json";

    const res = await doFetch(`${deps.baseUrl}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
      credentials: "omit",
      cache: "no-store",
    });
    if (res.status === 401) {
      deps.onUnauthorized();
      throw new ApiError(401, await readDetail(res));
    }
    if (!res.ok) throw new ApiError(res.status, await readDetail(res));
    if (res.status === 204) return undefined;
    return res.json();
  };
}

let transport: Transport | null = null;

export function setTransport(t: Transport): void {
  transport = t;
}

export function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  if (!transport) throw new Error("API transport not initialised");
  return transport(path, opts) as Promise<T>;
}
