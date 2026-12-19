import { expect } from "vitest";

/**
 * Rate-limit windows are fixed 60 s slots, so a burst can straddle two of them. Send twice the limit plus one
 * attempts: the first 429 must not come before attempt limit + 1, and one must come.
 */
export function expectLimited(statuses: number[], limit: number): void {
  const first = statuses.indexOf(429);
  expect(first, `statuses: ${statuses.join(",")}`).toBeGreaterThanOrEqual(limit);
  expect(statuses.slice(0, first).every((s) => s !== 429)).toBe(true);
}
