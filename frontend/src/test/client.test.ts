import { ApiError, createHttpTransport } from "../api/client";

function jsonResponse(status: number, body: unknown) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("http transport", () => {
  it("sends the token, the selected tenant and a correlation id", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse(200, [{ id: 1 }]));
    const t = createHttpTransport({ baseUrl: "/api/v1", getAccessToken: async () => "tok", onUnauthorized: vi.fn(), fetchImpl });

    await expect(t("/events", { tenantId: "T1" })).resolves.toEqual([{ id: 1 }]);

    const [url, init] = fetchImpl.mock.calls[0]!;
    expect(url).toBe("/api/v1/events");
    expect(init.headers.Authorization).toBe("Bearer tok");
    expect(init.headers["X-EHS-Tenant"]).toBe("T1");
    expect(init.headers["X-Correlation-ID"]).toBeTruthy();
    expect(init.credentials).toBe("omit");
  });

  it("does not call the API without a token and asks for sign-in", async () => {
    const fetchImpl = vi.fn();
    const onUnauthorized = vi.fn();
    const t = createHttpTransport({ baseUrl: "", getAccessToken: async () => null, onUnauthorized, fetchImpl });

    await expect(t("/me", {})).rejects.toMatchObject({ status: 401 });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it("asks for sign-in again when the API answers 401", async () => {
    const onUnauthorized = vi.fn();
    const t = createHttpTransport({
      baseUrl: "",
      getAccessToken: async () => "expired",
      onUnauthorized,
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(401, { detail: "Invalid token" })),
    });
    await expect(t("/me", {})).rejects.toMatchObject({ status: 401, detail: "Invalid token" });
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it("recognises the MFA-required refusal", async () => {
    const t = createHttpTransport({
      baseUrl: "",
      getAccessToken: async () => "tok",
      onUnauthorized: vi.fn(),
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(403, { detail: "MFA required for this role" })),
    });
    const err = await t("/events", { tenantId: "T1" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).isMfaRequired).toBe(true);
  });

  it("joins FastAPI validation messages", async () => {
    const t = createHttpTransport({
      baseUrl: "",
      getAccessToken: async () => "tok",
      onUnauthorized: vi.fn(),
      fetchImpl: vi.fn().mockResolvedValue(jsonResponse(422, { detail: [{ msg: "bad start" }, { msg: "bad end" }] })),
    });
    await expect(t("/kitsune/schedule", { method: "PUT", body: {} })).rejects.toMatchObject({ detail: "bad start; bad end" });
  });

  it("returns nothing for 204 and sends JSON bodies", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    const t = createHttpTransport({ baseUrl: "", getAccessToken: async () => "tok", onUnauthorized: vi.fn(), fetchImpl });
    await expect(t("/kitsune/pause", { method: "PUT", body: { paused: true } })).resolves.toBeUndefined();
    const init = fetchImpl.mock.calls[0]![1];
    expect(init.method).toBe("PUT");
    expect(init.headers["Content-Type"]).toBe("application/json");
    expect(JSON.parse(init.body)).toEqual({ paused: true });
  });
});
