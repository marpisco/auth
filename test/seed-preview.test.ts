import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import raw from "../wrangler.jsonc?raw";
import { DEMO_ADMIN_ID, DEMO_APPS, DEMO_USER_ID, demoStatements } from "../scripts/lib/demo";
import { hashDemoPassword, passwordStatements } from "../scripts/lib/demoPassword";
import { checkPreviewTarget, type WranglerConfig } from "../scripts/lib/previewTarget";
import { CLIENT_ID, createClient, getClient, listUserApps, matchesRedirectUri, validateRedirectUri } from "../src/db/clients";
import { createGroup, GROUP_NAME, listGroups } from "../src/db/groups";
import { createUser, listUsers, USERNAME } from "../src/db/users";
import { validLogoDataUrl } from "../src/lib/logo";
import { DUMMY_PHC, verifyPassword } from "../src/lib/password";
import { nowS } from "../src/lib/time";
import { TestBrowser } from "./helpers/browser";

const config = () => JSON.parse((raw as string).replace(/^\s*\/\/.*$/gm, "")) as WranglerConfig;
const run = (sql: string[]) => env.DB.batch(sql.map((s) => env.DB.prepare(s)));
const seed = async () => run(await demoStatements(nowS()));
const dump = async () => {
  const tables = ["users", "groups", "memberships", "clients", "api_keys", "setup_links", "sessions", "passkeys", "audit_log"];
  return Promise.all(tables.map(async (t) => (await env.DB.prepare(`SELECT * FROM ${t} ORDER BY rowid`).all()).results));
};
const demoRows = async () =>
  (await env.DB.prepare("SELECT id, password_hash FROM users WHERE id IN (?, ?)").bind(DEMO_ADMIN_ID, DEMO_USER_ID).all<{ id: string; password_hash: string | null }>()).results;

describe("the target guard", () => {
  it("accepts the previews database of wrangler.jsonc", () => {
    expect(checkPreviewTarget(config())).toEqual({ name: "auth-preview", id: "2ae50380-ec62-464b-a5fe-678ee3c426ed" });
  });
  it("refuses the production id, even when previews name it too", () => {
    const c = config();
    const live = c.env!.production!.d1_databases![0]!.database_id;
    c.env!.preview!.d1_databases![0]!.database_id = live;
    expect(() => checkPreviewTarget(c)).toThrow(/production/);
    c.env!.production!.previews!.d1_databases![0]!.database_id = live;
    expect(() => checkPreviewTarget(c)).toThrow(/production/);
  });
  it("refuses the production name, a mismatch with previews, and anything missing", () => {
    const named = config();
    named.env!.preview!.d1_databases![0]!.database_name = "auth";
    expect(() => checkPreviewTarget(named)).toThrow(/production/);
    const other = config();
    other.env!.preview!.d1_databases![0]!.database_id = "00000000-0000-0000-0000-000000000000";
    expect(() => checkPreviewTarget(other)).toThrow(/different/);
    for (const drop of [(c: WranglerConfig) => delete c.env!.preview, (c: WranglerConfig) => delete c.env!.production!.previews, (c: WranglerConfig) => delete c.env!.production!.d1_databases]) {
      const c = config();
      drop(c);
      expect(() => checkPreviewTarget(c)).toThrow();
    }
  });
});

describe("the demo data", () => {
  it("passes the app's validators and constraints", async () => {
    await seed();
    const users = await listUsers(env.DB);
    expect(users).toHaveLength(27);
    for (const u of users) {
      expect(u.username).toMatch(USERNAME);
      expect(u.email).toMatch(/^[a-z0-9._-]+@example\.test$/);
      expect(u.name.length).toBeLessThanOrEqual(100);
    }
    const groups = await listGroups(env.DB);
    for (const g of groups) expect(g.name).toMatch(GROUP_NAME);
    expect(groups.find((g) => g.name === "demo-empty")!.memberCount).toBe(0);
    expect(groups.find((g) => g.name === "demo-everyone")!.memberCount).toBe(users.length - 1);
    for (const app of DEMO_APPS) {
      const c = (await getClient(env.DB, app.id))!;
      expect(c.id).toMatch(CLIENT_ID);
      for (const uri of [...c.redirectUris, ...c.postLogoutRedirectUris]) expect(validateRedirectUri(uri)).toBe(true);
      if (c.launchUrl) expect(validateRedirectUri(c.launchUrl)).toBe(true);
      if (c.logo) expect(validLogoDataUrl(c.logo)).toBe(true);
      if (c.mcp) expect(c.redirectUris.join()).not.toContain("*");
    }
    expect(matchesRedirectUri((await getClient(env.DB, "demo-previews"))!.redirectUris, "https://a1-demo.previews.example.test/cb")).toBe(true);
    expect((await listUserApps(env.DB, DEMO_USER_ID)).map((c) => c.id)).toEqual(["demo-home", "demo-photos", "demo-status"]);
    expect((await env.DB.prepare("PRAGMA foreign_key_check").all()).results).toEqual([]);
    expect(await env.DB.prepare("SELECT count(*) n FROM users WHERE password_hash IS NOT NULL").first("n")).toBe(0);
  });

  it("running it again changes nothing", async () => {
    await seed();
    const before = await dump();
    await seed();
    expect(await dump()).toEqual(before);
  });

  it("keeps a person's rows that take a demo name, and skips what would hang off the demo ones", async () => {
    const person = await createUser(env.DB, { email: "me@x.test", name: "Me", username: "demo-admin" });
    const group = await createGroup(env.DB, { name: "demo-engineering", description: "mine" });
    await createClient(env.DB, { id: "demo-photos", name: "mine", redirectUris: ["https://mine.example.test/cb"], postLogoutRedirectUris: [], allowedGroupId: group.id });
    await seed();
    expect((await listUsers(env.DB)).find((u) => u.username === "demo-admin")!.id).toBe(person.id);
    expect((await listGroups(env.DB)).find((g) => g.name === "demo-engineering")).toMatchObject({ id: group.id, description: "mine", memberCount: 0 });
    expect((await getClient(env.DB, "demo-photos"))!.name).toBe("mine");
    expect(await env.DB.prepare("SELECT count(*) n FROM api_keys").first("n")).toBe(0);
    expect((await env.DB.prepare("PRAGMA foreign_key_check").all()).results).toEqual([]);
  });

  it("a script-made password signs in through the Worker; it is replaced only when the password changes", async () => {
    await seed();
    const password = "first-test-password-123";
    const first = await passwordStatements(await demoRows(), password);
    expect(first).toHaveLength(2);
    await run(first);
    const [row] = await demoRows();
    expect(row!.password_hash!.split("$").slice(0, 4)).toEqual(DUMMY_PHC.split("$").slice(0, 4));
    expect(await verifyPassword(password, row!.password_hash!)).toBe(true);
    expect(await passwordStatements(await demoRows(), password)).toEqual([]);

    const b = new TestBrowser();
    const res = await b.postJson("/signin/password", { user: "demo-admin", password }, { headers: { "CF-Connecting-IP": b.ip } });
    expect(res.status).toBe(200);
    const page = await b.get("/admin/users");
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("demo-nogroup@example.test");

    expect(await passwordStatements(await demoRows(), "second-test-password-456")).toHaveLength(2);
    expect(await hashDemoPassword(password)).not.toBe(await hashDemoPassword(password));
  }, 60000);
});
