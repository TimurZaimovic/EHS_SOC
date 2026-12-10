import { buildDefaults, loadConfig, mergeConfig } from "../config";

const defaults = { oidcAuthority: "http://localhost:8080/realms/ehs", oidcClientId: "ehs-portal", apiBase: "/api/v1" };

describe("runtime config", () => {
  it("takes well-formed values from the server", () => {
    expect(mergeConfig(defaults, { oidcAuthority: "https://sso.example.org/realms/ehs", oidcClientId: "portal-2", apiBase: "/api/v2" }))
      .toEqual({ oidcAuthority: "https://sso.example.org/realms/ehs", oidcClientId: "portal-2", apiBase: "/api/v2" });
  });

  it.each<[Record<string, string>, string]>([
    [{ oidcAuthority: "http://sso.example.org/realms/ehs" }, "plain http off localhost"],
    [{ oidcAuthority: "javascript:alert(1)" }, "script URL"],
    [{ apiBase: "https://evil.example/api" }, "absolute API base"],
    [{ apiBase: "//evil.example/api" }, "protocol-relative API base"],
    [{ oidcClientId: "a b<script>" }, "odd client id"],
  ])("ignores %j (%s)", (raw) => {
    expect(mergeConfig(defaults, raw)).toEqual(defaults);
  });

  it("uses /config.json when served as JSON", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ oidcAuthority: "https://sso.example.org/realms/ehs" }), {
        headers: { "content-type": "application/json" },
      }),
    );
    expect((await loadConfig(fetchImpl)).oidcAuthority).toBe("https://sso.example.org/realms/ehs");
  });

  it("falls back to build settings when the dev server returns index.html", async () => {
    const fetchImpl = vi.fn().mockResolvedValue(new Response("<!doctype html>", { headers: { "content-type": "text/html" } }));
    expect(await loadConfig(fetchImpl)).toEqual(buildDefaults());
  });

  it("falls back when the request fails", async () => {
    expect(await loadConfig(vi.fn().mockRejectedValue(new TypeError("offline")))).toEqual(buildDefaults());
  });
});
