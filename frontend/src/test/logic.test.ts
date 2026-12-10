import type { Me } from "../api/types";
import { safeReturnTo } from "../auth/oidc";
import { validateWindows } from "../pages/Kitsune";
import { initialTenant } from "../tenant/TenantContext";

describe("safeReturnTo", () => {
  it.each([
    ["/events?severity=high", "/events?severity=high"],
    ["https://evil.example/", "/"],
    ["//evil.example/", "/"],
    ["/\\evil.example", "/"],
    [undefined, "/"],
    [42, "/"],
  ])("%j → %s", (input, expected) => {
    expect(safeReturnTo(input)).toBe(expected);
  });
});

describe("validateWindows", () => {
  it("accepts a normal schedule", () => {
    expect(validateWindows([{ days: [0, 1], start: "08:00", end: "12:00" }])).toBeNull();
  });
  it("needs at least one day", () => {
    expect(validateWindows([{ days: [], start: "08:00", end: "12:00" }])).toMatch(/at least one day/);
  });
  it("rejects windows that end before they start", () => {
    expect(validateWindows([{ days: [0], start: "22:00", end: "06:00" }])).toMatch(/Split overnight/);
  });
  it("rejects empty times", () => {
    expect(validateWindows([{ days: [0], start: "", end: "12:00" }])).toMatch(/start and end/);
  });
});

describe("initialTenant", () => {
  const me: Me = {
    id: "u", email: null, display_name: null, platform_role: null,
    memberships: [
      { tenant_id: "A", tenant_name: "Alpha", roles: ["tenant_viewer"], permissions: [] },
      { tenant_id: "B", tenant_name: "Beta", roles: ["tenant_viewer"], permissions: [] },
    ],
  };
  it("restores a stored tenant the user still belongs to", () => {
    expect(initialTenant(me, "B")?.tenant_id).toBe("B");
  });
  it("ignores a stored tenant the user no longer belongs to", () => {
    expect(initialTenant(me, "GONE")?.tenant_id).toBe("A");
  });
});
