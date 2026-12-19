import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clearPassword, getPasswordHash, getUser, setPassword, setPasswordAllowed } from "../src/db/users";
import { DUMMY_PHC, hashPassword, passwordHasher, verifyPassword } from "../src/lib/password";
import { TestBrowser } from "./helpers/browser";
import { seedUser, signIn } from "./helpers/seed";

const PW = "correct horse battery staple";
let ipCounter = 0;
const freshIp = () => `198.51.100.${++ipCounter}`;

async function passwordUser(opts: { withPassword?: boolean } = {}) {
  const u = await seedUser({ email: `pw-${crypto.randomUUID().slice(0, 8)}@x.test`, name: "Pass Word" });
  await setPasswordAllowed(env.DB, u.id, true);
  if (opts.withPassword !== false) await setPassword(env.DB, u.id, await hashPassword(PW));
  return (await getUser(env.DB, u.id))!;
}
const signInPassword = (b: TestBrowser, user: string, password: string, ip = freshIp()) =>
  b.postJson("/signin/password", { user, password, returnTo: "/account" }, { headers: { "CF-Connecting-IP": ip } });

afterEach(() => {
  vi.restoreAllMocks();
});

describe("argon2id hashing", () => {
  it("stores a PHC string with m=65536 t=3 p=4 and a 16-byte salt, and verifies it", async () => {
    const phc = await hashPassword(PW);
    expect(phc).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
    expect(await verifyPassword(PW, phc)).toBe(true);
    expect(await verifyPassword("wrong", phc)).toBe(false);
    expect(await hashPassword(PW)).not.toBe(phc);
  }, 30000);
  it("the dummy hash is a valid argon2id hash with the same parameters", () => {
    expect(DUMMY_PHC).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=4\$/);
  });
});

describe("sign-in with a password", () => {
  it("start answers password only for a password-allowed user with a password set", async () => {
    const withPw = await passwordUser();
    const noPw = await passwordUser({ withPassword: false });
    const start = async (user: string) => (await new TestBrowser().postJson("/signin/start", { user })).json();
    expect(await start(withPw.username)).toEqual({ method: "password" });
    expect(await start(noPw.username)).toEqual({ method: "passkey" });
  }, 30000);

  it("right password → session, welcome name and return target; nothing echoes the password", async () => {
    const u = await passwordUser();
    const b = new TestBrowser();
    const log = vi.spyOn(console, "log");
    const err = vi.spyOn(console, "error");
    const r = await signInPassword(b, u.username, PW);
    expect(r.status).toBe(200);
    const text = await r.text();
    expect(JSON.parse(text)).toEqual({ redirect: "/account", name: "Pass Word" });
    expect(b.cookie("__Host-session")).toBeTruthy();
    expect(text).not.toContain(PW);
    expect(JSON.stringify([...log.mock.calls, ...err.mock.calls])).not.toContain(PW);
  }, 30000);

  it("wrong password → 401 permission denied, no session, password not logged", async () => {
    const u = await passwordUser();
    const b = new TestBrowser();
    const log = vi.spyOn(console, "log");
    const r = await signInPassword(b, u.email, "not the password");
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "permission denied" });
    expect(b.cookie("__Host-session")).toBeUndefined();
    expect(JSON.stringify(log.mock.calls)).not.toContain("not the password");
  }, 30000);

  it.each(["unknown", "disabled", "not allowed"])("%s user → 401 after a dummy hash check", async (kind) => {
    let login = "nobody-here";
    if (kind === "disabled") {
      const u = await passwordUser();
      await env.DB.prepare("UPDATE users SET disabled = 1 WHERE id = ?").bind(u.id).run();
      login = u.username;
    }
    if (kind === "not allowed") login = (await seedUser()).username;
    const verify = vi.spyOn(passwordHasher, "verify");
    const r = await signInPassword(new TestBrowser(), login, PW);
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "permission denied" });
    expect(verify).toHaveBeenCalledTimes(1);
    expect(verify.mock.calls[0][1]).toBe(DUMMY_PHC);
  }, 30000);

  it("needs the CSRF token", async () => {
    const r = await new TestBrowser().postJson("/signin/password", { user: "x", password: "y" }, { csrf: false });
    expect(r.status).toBe(403);
  });

  it("rate limit per IP: 5 a minute, then 429 without checking the password", async () => {
    // Hashing is stubbed so the attempts fit well inside one limiter window however slow argon2 runs.
    const verify = vi.spyOn(passwordHasher, "verify").mockResolvedValue(false);
    const ip = freshIp();
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await signInPassword(new TestBrowser(), `nobody-${i}`, "x", ip)).status);
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
    verify.mockClear();
    expect((await signInPassword(new TestBrowser(), "nobody", "x", ip)).status).toBe(429);
    expect(verify).not.toHaveBeenCalled();
  }, 60000);

  it("rate limit per account: 20 a minute across IPs, then 429", async () => {
    vi.spyOn(passwordHasher, "verify").mockResolvedValue(false);
    const statuses: number[] = [];
    for (let i = 0; i < 21; i++) statuses.push((await signInPassword(new TestBrowser(), "Target-Account", "x")).status);
    expect(statuses.slice(0, 20).every((s) => s === 401)).toBe(true);
    expect(statuses[20]).toBe(429);
  }, 120000);
});

describe("admin and account", () => {
  async function admin() {
    const b = new TestBrowser();
    await signIn(b, await seedUser({ admin: true }));
    return b;
  }

  it("admin allows passwords, clears a password, and revoking clears the hash and the user's sessions", async () => {
    const a = await admin();
    const u = await seedUser();
    const ub = new TestBrowser();
    const sid = await signIn(ub, u);
    await a.postForm(`/admin/users/${u.id}/password-allow`, {});
    expect((await getUser(env.DB, u.id))?.passwordAllowed).toBe(true);
    await setPassword(env.DB, u.id, DUMMY_PHC);
    await a.postForm(`/admin/users/${u.id}/password-clear`, {});
    expect(await getPasswordHash(env.DB, u.id)).toBeNull();
    expect((await getUser(env.DB, u.id))?.passwordAllowed).toBe(true);
    await setPassword(env.DB, u.id, DUMMY_PHC);
    const r = await a.postForm(`/admin/users/${u.id}/password-revoke`, {});
    expect(r.headers.get("location")).toBe(`/admin/users/${u.id}?notice=updated`);
    expect(await getUser(env.DB, u.id)).toMatchObject({ passwordAllowed: false, hasPassword: false });
    expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(sid).first()).toBeNull();
  });

  it("account: no password section unless allowed", async () => {
    const b = new TestBrowser();
    await signIn(b, await seedUser());
    expect(await (await b.get("/account")).text()).not.toContain('action="/account/password"');
    expect((await b.postForm("/account/password", { password: "x".repeat(12), confirm: "x".repeat(12) })).status).toBe(403);
  });

  it("account: set a password (12–128, confirmed), then change it only with the current one", async () => {
    const u = await passwordUser({ withPassword: false });
    const b = new TestBrowser();
    await signIn(b, u);
    expect(await (await b.get("/account")).text()).toContain('action="/account/password"');
    const set = (fields: Record<string, string>) => b.postForm("/account/password", fields);
    const where = async (fields: Record<string, string>) => (await set(fields)).headers.get("location");
    expect(await where({ password: "short", confirm: "short" })).toBe("/account?notice=password-short");
    expect(await where({ password: "x".repeat(129), confirm: "x".repeat(129) })).toBe("/account?notice=password-short");
    expect(await where({ password: PW, confirm: `${PW}!` })).toBe("/account?notice=password-mismatch");
    expect(await where({ password: PW, confirm: PW })).toBe("/account?notice=password-set");
    expect(await verifyPassword(PW, (await getPasswordHash(env.DB, u.id))!)).toBe(true);
    const next = "another long passphrase";
    expect(await where({ password: next, confirm: next })).toBe("/account?notice=password-wrong");
    expect(await where({ current: "wrong one entirely", password: next, confirm: next })).toBe("/account?notice=password-wrong");
    expect(await where({ current: PW, password: next, confirm: next })).toBe("/account?notice=password-set");
    expect(await verifyPassword(next, (await getPasswordHash(env.DB, u.id))!)).toBe(true);
    await clearPassword(env.DB, u.id);
  }, 60000);
});

describe("review fixes", () => {
  it("I1: setting or changing the password ends the user's other sessions, keeps this one", async () => {
    const u = await passwordUser({ withPassword: false });
    const b = new TestBrowser(); const sid = await signIn(b, u);
    const other = new TestBrowser(); const otherSid = await signIn(other, u);
    expect((await b.postForm("/account/password", { password: PW, confirm: PW })).headers.get("location")).toBe("/account?notice=password-set");
    expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(otherSid).first()).toBeNull();
    expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(sid).first()).not.toBeNull();
  }, 30000);
});

describe("I2 one lookup", () => {
  it("unknown, passkey-only and password users cost the same: one D1 query and one argon2 check", async () => {
    const pw = await passwordUser();
    const pk = await seedUser();
    const counts: number[] = [];
    for (const login of ["nobody-at-all", pk.username, pw.username]) {
      const proto = Object.getPrototypeOf(env.DB) as { prepare: (...a: unknown[]) => unknown };
      const prepare = vi.spyOn(proto, "prepare");
      const verify = vi.spyOn(passwordHasher, "verify");
      const r = await signInPassword(new TestBrowser(), login, "wrong password here");
      expect(r.status).toBe(401);
      expect(verify).toHaveBeenCalledTimes(1);
      counts.push(prepare.mock.calls.length);
      vi.restoreAllMocks();
    }
    expect(counts).toEqual([1, 1, 1]);
  }, 60000);
});

describe("M1 account limiter keys", () => {
  it("username and email share one per-user limit; a locked sign-in doesn't lock the owner's own password change", async () => {
    const u = await passwordUser();
    const fast = vi.spyOn(passwordHasher, "verify").mockResolvedValue(false);
    const statuses: number[] = [];
    for (let i = 0; i < 21; i++) statuses.push((await signInPassword(new TestBrowser(), i % 2 ? u.email : u.username, "x")).status);
    expect(statuses.slice(0, 20).every((s) => s === 401)).toBe(true);
    expect(statuses[20]).toBe(429);
    fast.mockRestore();
    const b = new TestBrowser(); await signIn(b, u);
    const next = "a brand new long passphrase";
    expect((await b.postForm("/account/password", { current: PW, password: next, confirm: next })).headers.get("location")).toBe("/account?notice=password-set");
  }, 180000);
});

describe("M2 clear password", () => {
  it("clearing a user's password also ends their sessions, and the page says so", async () => {
    const a = new TestBrowser(); await signIn(a, await seedUser({ admin: true }));
    const u = await passwordUser(); const ub = new TestBrowser(); const sid = await signIn(ub, u);
    expect(await (await a.get(`/admin/users/${u.id}`)).text()).toContain("clearing or revoking the password signs the user out everywhere");
    await a.postForm(`/admin/users/${u.id}/password-clear`, {});
    expect(await getPasswordHash(env.DB, u.id)).toBeNull();
    expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(sid).first()).toBeNull();
  }, 30000);
});

describe("M7 first password needs a recent sign-in", () => {
  it("a session older than 10 minutes can't set the first password", async () => {
    const u = await passwordUser({ withPassword: false });
    const b = new TestBrowser(); const sid = await signIn(b, u);
    await env.DB.prepare("UPDATE sessions SET created_at = created_at - 601 WHERE id = ?").bind(sid).run();
    expect((await b.postForm("/account/password", { password: PW, confirm: PW })).headers.get("location")).toBe("/account?notice=password-reauth");
    expect(await getPasswordHash(env.DB, u.id)).toBeNull();
    const fresh = new TestBrowser(); await signIn(fresh, u);
    expect((await fresh.postForm("/account/password", { password: PW, confirm: PW })).headers.get("location")).toBe("/account?notice=password-set");
  }, 30000);
});
