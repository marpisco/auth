import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createApiKey, revokeApiKey } from "../src/db/apiKeys";
import { createGroup, isMember } from "../src/db/groups";
import { createSession } from "../src/db/sessions";
import { createSetupLink, setupLinkExists } from "../src/db/setupLinks";
import { getUser, getUserByLogin } from "../src/db/users";
import { hashToken } from "../src/lib/tokens";
import { TestBrowser } from "./helpers/browser";
import { seedClient, seedUser, signIn } from "./helpers/seed";

async function adminKey() {
  const admin = await seedUser({ admin: true, email: "root@x.test" });
  const { key } = await createApiKey(env.DB, { ownerId: admin.id, label: "test" });
  return { admin, key };
}

function api(key: string | null, method: string, path: string, body?: unknown) {
  const headers: Record<string, string> = {};
  if (key) headers.Authorization = `Bearer ${key}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  return exports.default.fetch(
    new Request(`${env.ISSUER}/api/v1${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }),
  );
}

const auditRows = async () =>
  (await env.DB.prepare("SELECT actor, via, action, target FROM audit_log ORDER BY id").all<Record<string, string>>()).results;

describe("API keys", () => {
  it("admin page creates a key shown once, stores only its hash, lists and revokes it", async () => {
    const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true }));
    const r = await b.postForm("/admin/api-keys", { label: "laptop script" });
    expect(r.status).toBe(200);
    const key = (await r.text()).match(/data-secret="(ak_[A-Za-z0-9_-]{43})"/)![1];
    const row = await env.DB.prepare("SELECT id, key_hash FROM api_keys").first<{ id: string; key_hash: string }>();
    expect(row?.key_hash).toBe(await hashToken(key));
    const list = await (await b.get("/admin/api-keys")).text();
    expect(list).toContain("laptop script"); expect(list).not.toContain(key);
    expect((await api(key, "GET", "/users")).status).toBe(200);
    await b.postForm(`/admin/api-keys/${row!.id}/revoke`, {});
    expect((await api(key, "GET", "/users")).status).toBe(401);
  });
  it("no key, a wrong key or a revoked key → 401 with WWW-Authenticate; a non-admin's key → 403", async () => {
    const { admin, key } = await adminKey();
    for (const k of [null, "ak_wrong", "not-a-key"]) {
      const r = await api(k, "GET", "/users");
      expect(r.status).toBe(401); expect(r.headers.get("www-authenticate")).toContain("Bearer");
    }
    const user = await seedUser();
    const { key: userKey } = await createApiKey(env.DB, { ownerId: user.id, label: "x" });
    expect((await api(userKey, "GET", "/users")).status).toBe(403);
    const { key: k2, apiKey } = await createApiKey(env.DB, { ownerId: admin.id, label: "y" });
    await revokeApiKey(env.DB, apiKey.id);
    expect((await api(k2, "GET", "/users")).status).toBe(401);
    await env.DB.prepare("UPDATE users SET disabled = 1 WHERE id = ?").bind(admin.id).run();
    expect((await api(key, "GET", "/users")).status).toBe(403);
  });
  it("answers are JSON, no-store, set no cookies, and record last use", async () => {
    const { key } = await adminKey();
    const r = await api(key, "GET", "/users");
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(r.headers.get("content-type")).toContain("application/json");
    expect(r.headers.getSetCookie()).toEqual([]);
    expect(await env.DB.prepare("SELECT last_used_at FROM api_keys").first("last_used_at")).not.toBeNull();
  });
});

describe("M10 last use", () => {
  it("is written only for an accepted key, and at most once an hour", async () => {
    const user = await seedUser(); const { key: userKey } = await createApiKey(env.DB, { ownerId: user.id, label: "x" });
    expect((await api(userKey, "GET", "/users")).status).toBe(403);
    expect(await env.DB.prepare("SELECT last_used_at FROM api_keys WHERE owner_id = ?").bind(user.id).first("last_used_at")).toBeNull();
    const { admin, key } = await adminKey();
    const lastUsed = () => env.DB.prepare("SELECT last_used_at FROM api_keys WHERE owner_id = ?").bind(admin.id).first<number>("last_used_at");
    await api(key, "GET", "/users");
    const first = await lastUsed();
    expect(first).not.toBeNull();
    await env.DB.prepare("UPDATE api_keys SET last_used_at = last_used_at - 600 WHERE owner_id = ?").bind(admin.id).run();
    await api(key, "GET", "/users");
    expect(await lastUsed()).toBe(first! - 600);
    await env.DB.prepare("UPDATE api_keys SET last_used_at = last_used_at - 4000 WHERE owner_id = ?").bind(admin.id).run();
    await api(key, "GET", "/users");
    expect(await lastUsed()).toBeGreaterThanOrEqual(first!);
  });
});

describe("M5 audit details", () => {
  it("user.create records the admin flag", async () => {
    const { key } = await adminKey();
    await api(key, "POST", "/users", { email: "boss@x.test", name: "Boss", admin: true });
    expect((await auditRows()).map((r) => r.action)).toEqual(["user.create:admin"]);
  });
  it("deleting things that don't exist is a 404 and writes no audit row", async () => {
    const { key } = await adminKey(); const u = await seedUser(); const g = await createGroup(env.DB, { name: "family" });
    expect((await api(key, "DELETE", "/sessions/ses_nope")).status).toBe(404);
    expect((await api(key, "DELETE", "/setup-links/sul_nope")).status).toBe(404);
    expect((await api(key, "DELETE", `/groups/${g.id}/members/${u.id}`)).status).toBe(404);
    expect((await api(key, "DELETE", "/groups/grp_nope")).status).toBe(404);
    expect(await auditRows()).toEqual([]);
  });
  it("API keys created and revoked on the admin page are audited (via session)", async () => {
    const me = await seedUser({ admin: true }); const b = new TestBrowser(); await signIn(b, me);
    await b.postForm("/admin/api-keys", { label: "k" });
    const id = (await env.DB.prepare("SELECT id FROM api_keys").first<{ id: string }>())!.id;
    await b.postForm(`/admin/api-keys/${id}/revoke`, {});
    expect(await auditRows()).toEqual([
      { actor: me.id, via: "session", action: "api_key.create", target: id },
      { actor: me.id, via: "session", action: "api_key.revoke", target: id },
    ]);
    expect((await b.postForm("/admin/api-keys/key_nope/revoke", {})).status).toBe(404);
    expect(await auditRows()).toHaveLength(2);
  });
});

describe("/api/v1", () => {
  it("users: list, create (setup URL once), update, setup link; every write audited without secrets", async () => {
    const { admin, key } = await adminKey();
    const list = await (await api(key, "GET", "/users")).json<{ users: Record<string, unknown>[] }>();
    expect(list.users[0]).toMatchObject({ email: "root@x.test", username: "root", admin: true });
    expect(list.users[0]).not.toHaveProperty("password_hash");

    const created = await api(key, "POST", "/users", { email: "New@X.test", name: "New", username: "newbie" });
    expect(created.status).toBe(201);
    const c = await created.json<{ user: { id: string }; setup_url: string }>();
    expect(c.setup_url).toMatch(/^https:\/\/auth\.example\.test\/setup\/[A-Za-z0-9_-]{43}$/);
    expect((await api(key, "POST", "/users", { email: "new@x.test", name: "Dup" })).status).toBe(409);
    expect((await api(key, "POST", "/users", { email: "nope", name: "X" })).status).toBe(400);

    const patched = await api(key, "PATCH", `/users/${c.user.id}`, { name: "Renamed", admin: true, password_allowed: true });
    expect(patched.status).toBe(200);
    expect(await getUser(env.DB, c.user.id)).toMatchObject({ name: "Renamed", isAdmin: true, passwordAllowed: true });
    expect((await api(key, "PATCH", `/users/${admin.id}`, { disabled: true })).status).toBe(409);
    expect((await api(key, "PATCH", "/users/usr_nope", { name: "x" })).status).toBe(404);

    const link = await api(key, "POST", `/users/${c.user.id}/setup-links`);
    expect(link.status).toBe(201);
    const { setup_url } = await link.json<{ setup_url: string }>();

    const rows = await auditRows();
    expect(rows.map((r) => r.action)).toEqual(["user.create", "user.update:name,admin,password_allowed", "setup_link.create"]);
    expect(rows.every((r) => r.actor === admin.id && r.via.startsWith("api-key:"))).toBe(true);
    const all = JSON.stringify(rows);
    expect(all).not.toContain(setup_url.split("/").pop()!); expect(all).not.toContain(c.setup_url.split("/").pop()!);
  });
  it("disabling a user ends their sessions", async () => {
    const { key } = await adminKey(); const u = await seedUser(); const b = new TestBrowser(); await signIn(b, u);
    expect((await api(key, "PATCH", `/users/${u.id}`, { disabled: true })).status).toBe(200);
    expect(await env.DB.prepare("SELECT count(*) AS n FROM sessions WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
  });
  it("disabling a user deletes their open setup links", async () => {
    const { key } = await adminKey(); const u = await seedUser(); const { token, link } = await createSetupLink(env.DB, u.id, "cli");
    expect((await api(key, "PATCH", `/users/${u.id}`, { disabled: true })).status).toBe(200);
    expect((await api(key, "PATCH", `/users/${u.id}`, { disabled: false })).status).toBe(200);
    expect(await setupLinkExists(env.DB, link.id)).toBe(false);
    expect((await new TestBrowser().get(`/setup/${token}`)).status).toBe(410);
    expect((await auditRows()).map((r) => r.action)).toEqual(["user.update:disabled", "user.update:disabled"]);
  });
  it("no setup link for a disabled user; enabling clears what the disabled period left", async () => {
    const { key } = await adminKey(); const u = await seedUser();
    expect((await api(key, "PATCH", `/users/${u.id}`, { disabled: true })).status).toBe(200);
    expect((await api(key, "POST", `/users/${u.id}/setup-links`)).status).toBe(409);
    await createSetupLink(env.DB, u.id, "cli"); await createSession(env.DB, u.id, "ua");
    expect((await api(key, "PATCH", `/users/${u.id}`, { disabled: false })).status).toBe(200);
    expect(await env.DB.prepare("SELECT count(*) AS n FROM setup_links WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
    expect(await env.DB.prepare("SELECT count(*) AS n FROM sessions WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
    expect((await auditRows()).map((r) => r.action)).toEqual(["user.update:disabled", "user.update:disabled"]);
  });
  it("groups and members", async () => {
    const { key } = await adminKey(); const u = await seedUser();
    const g = await (await api(key, "POST", "/groups", { name: "family", description: "home" })).json<{ group: { id: string } }>();
    expect((await api(key, "POST", "/groups", { name: "family" })).status).toBe(409);
    expect((await api(key, "POST", "/groups", { name: "Bad Name" })).status).toBe(400);
    expect((await (await api(key, "GET", "/groups")).json<{ groups: unknown[] }>()).groups).toHaveLength(1);
    expect((await api(key, "POST", `/groups/${g.group.id}/members`, { user_id: u.id })).status).toBe(201);
    expect(await isMember(env.DB, u.id, g.group.id)).toBe(true);
    expect((await (await api(key, "GET", `/groups/${g.group.id}/members`)).json<{ members: { id: string }[] }>()).members.map((m) => m.id)).toEqual([u.id]);
    expect((await api(key, "DELETE", `/groups/${g.group.id}/members/${u.id}`)).status).toBe(200);
    expect(await isMember(env.DB, u.id, g.group.id)).toBe(false);
    const ss = await createGroup(env.DB, { name: "ss" }); await seedClient();
    expect((await api(key, "DELETE", `/groups/${(await env.DB.prepare("SELECT id FROM groups WHERE name='ss'").first<{ id: string }>())!.id}`)).status).toBe(409);
    expect(ss.name).toBe("ss");
    expect((await api(key, "DELETE", `/groups/${g.group.id}`)).status).toBe(200);
    expect((await auditRows()).map((r) => r.action)).toEqual(["group.create", "member.add", "member.remove", "group.delete"]);
  });
  it("apps: create (secret once), update, rotate, delete; secrets never audited", async () => {
    const { key } = await adminKey(); const g = await createGroup(env.DB, { name: "ss" });
    const body = { client_id: "demo", name: "Demo", redirect_uris: ["https://demo.example.test/cb"], group_id: g.id };
    const created = await api(key, "POST", "/apps", body);
    expect(created.status).toBe(201);
    const { app, client_secret } = await created.json<{ app: Record<string, unknown>; client_secret: string }>();
    expect(app).toMatchObject({ client_id: "demo", redirect_uris: ["https://demo.example.test/cb"] });
    expect(app).not.toHaveProperty("secret_hash");
    expect((await api(key, "POST", "/apps", { ...body, redirect_uris: ["http://evil.example/cb"] })).status).toBe(400);
    expect((await api(key, "PATCH", "/apps/demo", { name: "Demo 2" })).status).toBe(200);
    const rotated = await (await api(key, "POST", "/apps/demo/secret")).json<{ client_secret: string }>();
    expect(rotated.client_secret).not.toBe(client_secret);
    expect((await (await api(key, "GET", "/apps")).json<{ apps: { name: string }[] }>()).apps[0].name).toBe("Demo 2");
    expect((await api(key, "DELETE", "/apps/demo")).status).toBe(200);
    const all = JSON.stringify(await auditRows());
    expect(all).not.toContain(client_secret); expect(all).not.toContain(rotated.client_secret);
    expect((await auditRows()).map((r) => r.action)).toEqual(["app.create", "app.update", "app.secret_rotate", "app.delete"]);
  });
  it("setup links and sessions: list and delete", async () => {
    const { key } = await adminKey(); const u = await seedUser();
    const { link } = await createSetupLink(env.DB, u.id, "cli");
    const links = await (await api(key, "GET", "/setup-links")).json<{ setup_links: Record<string, unknown>[] }>();
    expect(links.setup_links[0]).toMatchObject({ id: link.id, status: "open" });
    expect(links.setup_links[0]).not.toHaveProperty("token_hash");
    expect((await api(key, "DELETE", `/setup-links/${link.id}`)).status).toBe(200);
    const b = new TestBrowser(); const sid = await signIn(b, u);
    const sessions = await (await api(key, "GET", "/sessions")).json<{ sessions: { id: string }[] }>();
    expect(sessions.sessions.map((s) => s.id)).toContain(sid);
    expect((await api(key, "DELETE", `/sessions/${sid}`)).status).toBe(200);
    expect((await b.get("/")).headers.get("location")).toBe("/signin");
    expect(await getUserByLogin(env.DB, u.username)).not.toBeNull();
  });
  it("unknown API path → 404 JSON; writes need a JSON body", async () => {
    const { key } = await adminKey();
    const r = await api(key, "GET", "/nope");
    expect(r.status).toBe(404); expect(await r.json()).toEqual({ error: "not_found" });
    const bad = await exports.default.fetch(new Request(`${env.ISSUER}/api/v1/groups`, {
      method: "POST", headers: { Authorization: `Bearer ${key}`, "Content-Type": "text/plain" }, body: "name=x",
    }));
    expect(bad.status).toBe(400);
  });
});
