import { afterEach, describe, expect, it, vi } from "vitest";
import { ipBucket } from "../src/lib/ip";
import { Argon2BusyError, MAX_ARGON2_JOBS, passwordHasher, withArgon2Lock } from "../src/lib/password";
import { TestBrowser } from "./helpers/browser";
import { expectLimited } from "./helpers/limits";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("I3 IP buckets", () => {
  it.each([
    ["203.0.113.7", "203.0.113.7"],
    ["::ffff:192.0.2.1", "192.0.2.1"],
    ["2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"],
    ["2001:db8:1:2::9", "2001:db8:1:2::/64"],
    ["2001:DB8:0001:0002:ffff::1", "2001:db8:1:2::/64"],
  ])("%s → %s", (ip, bucket) => expect(ipBucket(ip)).toBe(bucket));

  it("addresses in one IPv6 /64 share the per-IP password limit", async () => {
    vi.spyOn(passwordHasher, "verify").mockResolvedValue(false);
    const statuses: number[] = [];
    for (let i = 0; i < 11 && !statuses.includes(429); i++) {
      const r = await new TestBrowser().postJson("/signin/password", { user: `nobody-${i}`, password: "x" }, {
        headers: { "CF-Connecting-IP": `2001:db8:77:1::${i + 1}` },
      });
      statuses.push(r.status);
    }
    expectLimited(statuses, 5);
  }, 60000);
});

describe("M3 /signin/start limit", () => {
  it("is rate-limited per IP too", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 11 && !statuses.includes(429); i++) {
      const r = await new TestBrowser().postJson("/signin/start", { user: `n${i}` }, { headers: { "CF-Connecting-IP": "198.51.100.200" } });
      statuses.push(r.status);
    }
    expectLimited(statuses, 5);
  });
});

describe("I3 argon2 queue cap", () => {
  it(`at most ${MAX_ARGON2_JOBS} jobs may run or wait; the next one is refused at once`, async () => {
    const release: (() => void)[] = [];
    const jobs = Array.from({ length: MAX_ARGON2_JOBS }, () =>
      withArgon2Lock(() => new Promise<void>((r) => release.push(r))),
    );
    await expect(withArgon2Lock(async () => "late")).rejects.toBeInstanceOf(Argon2BusyError);
    for (let done = 0; done < MAX_ARGON2_JOBS; done++) {
      while (!release.length) await new Promise((r) => setTimeout(r, 1));
      release.shift()!();
    }
    await Promise.all(jobs);
    expect(await withArgon2Lock(async () => "ok")).toBe("ok");
  });
  it("a full queue answers 503 with Retry-After", async () => {
    vi.spyOn(passwordHasher, "verify").mockRejectedValue(new Argon2BusyError());
    const r = await new TestBrowser().postJson("/signin/password", { user: "someone", password: "x" }, {
      headers: { "CF-Connecting-IP": "198.51.100.201" },
    });
    expect(r.status).toBe(503);
    expect(r.headers.get("retry-after")).toBe("5");
  });
});
