import { dayRange, isStale, relativeTime, STALE_AFTER_MS } from "../lib/format";

const NOW = Date.parse("2026-12-09T12:00:00Z");

describe("relativeTime", () => {
  it.each([
    ["2026-12-09T11:59:50Z", "just now"],
    ["2026-12-09T11:55:00Z", "5 min ago"],
    ["2026-12-09T09:00:00Z", "3 h ago"],
    ["2026-12-06T12:00:00Z", "3 d ago"],
    ["2026-12-09T12:47:00Z", "in 47 min"],
  ])("%s → %s", (iso, expected) => {
    expect(relativeTime(iso, NOW)).toBe(expected);
  });

  it("says never for a missing time", () => {
    expect(relativeTime(null, NOW)).toBe("never");
  });
});

describe("isStale", () => {
  it("treats never-seen assets as not reporting", () => {
    expect(isStale(null, NOW)).toBe(true);
  });
  it("uses the one-hour threshold", () => {
    expect(isStale(new Date(NOW - STALE_AFTER_MS + 1000).toISOString(), NOW)).toBe(false);
    expect(isStale(new Date(NOW - STALE_AFTER_MS - 1000).toISOString(), NOW)).toBe(true);
  });
});

describe("dayRange", () => {
  it.each([
    [[0, 1, 2, 3, 4], "Mon–Fri"],
    [[0, 1, 2, 3, 4, 5, 6], "Every day"],
    [[0, 2, 5], "Mon, Wed, Sat"],
    [[5, 6], "Sat, Sun"],
  ])("%j → %s", (days, expected) => {
    expect(dayRange(days)).toBe(expected);
  });
});
