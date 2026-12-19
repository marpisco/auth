import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createApiKey } from "../src/db/apiKeys";
import { createClient, getClient } from "../src/db/clients";
import { createGroup } from "../src/db/groups";
import { TestBrowser } from "./helpers/browser";
import { authorizeUrl, exchange, getCode, newPkce } from "./helpers/oidc";
import { ensureGroup, seedUser, signIn } from "./helpers/seed";

// 1×1 transparent PNG
const PNG = Uint8Array.from(atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="), (c) => c.charCodeAt(0));
const SVG = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><script>alert(1)</script><rect width="1" height="1"/></svg>');

async function app(opts: { id: string; group?: string; everyone?: boolean; launchUrl?: string | null; mcp?: boolean }) {
  const g = await ensureGroup(opts.group ?? "ss");
  return createClient(env.DB, {
    id: opts.id, name: `App ${opts.id}`, redirectUris: [`https://${opts.id}.example.test/cb`], postLogoutRedirectUris: [],
    allowedGroupId: g.id, everyone: opts.everyone, launchUrl: opts.launchUrl === undefined ? `https://${opts.id}.example.test/` : opts.launchUrl ?? undefined,
    mcp: opts.mcp,
  });
}

async function adminBrowser() {
  const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true })); return b;
}

function clientForm(fields: Record<string, string>, logo?: { bytes: Uint8Array; type: string; name: string }) {
  const f = new FormData();
  for (const [k, v] of Object.entries(fields)) f.set(k, v);
  if (logo) f.set("logo", new File([logo.bytes], logo.name, { type: logo.type }));
  return f;
}

describe("everyone apps", () => {
  it("any active user can sign in to an everyone app; a group app still needs the group", async () => {
    const { client, secret } = await app({ id: "open", everyone: true });
    const u = await seedUser(); const b = new TestBrowser(); await signIn(b, u);
    const c = await getCode(b, client);
    expect((await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri })).status).toBe(200);
    const { client: closed } = await app({ id: "closed", group: "family" });
    expect((await b.get(authorizeUrl(closed, { challenge: (await newPkce()).challenge }))).status).toBe(403);
  });
});

describe("app directory", () => {
  it("launch URL must be https (http only on localhost)", async () => {
    const g = await createGroup(env.DB, { name: "ss" });
    const base = { id: "x1", name: "x", redirectUris: ["https://x.example.test/cb"], postLogoutRedirectUris: [], allowedGroupId: g.id };
    await expect(createClient(env.DB, { ...base, launchUrl: "http://x.example.test/" })).rejects.toThrow();
    await expect(createClient(env.DB, { ...base, launchUrl: "javascript:alert(1)" })).rejects.toThrow();
    expect((await createClient(env.DB, { ...base, launchUrl: "https://x.example.test/" })).client.launchUrl).toBe("https://x.example.test/");
  });
  it("/account lists the apps a user can open: their groups' and everyone apps with a launch URL, never MCP apps", async () => {
    const u = await seedUser({ groups: ["ss"] });
    await app({ id: "mine", group: "ss" });
    await app({ id: "open", everyone: true });
    await app({ id: "nolaunch", group: "ss", launchUrl: null });
    await app({ id: "other", group: "family" });
    await app({ id: "claude", group: "ss", mcp: true });
    const b = new TestBrowser(); await signIn(b, u);
    const body = await (await b.get("/account")).text();
    expect(body).toContain('href="https://mine.example.test/"');
    expect(body).toContain('href="https://open.example.test/"');
    for (const hidden of ["nolaunch", "other", "claude"]) expect(body).not.toContain(`App ${hidden}`);
  });
  it("admin uploads a PNG logo; it is served with its type, cached by version, and shown on /account", async () => {
    const a = await adminBrowser(); const g = await createGroup(env.DB, { name: "ss" });
    const r = await a.postMultipart("/admin/clients", clientForm({
      client_id: "pic", name: "Pic", redirect_uris: "https://pic.example.test/cb", group_id: g.id, launch_url: "https://pic.example.test/", everyone: "1",
    }, { bytes: PNG, type: "image/png", name: "logo.png" }));
    expect(r.status).toBe(200);
    expect((await getClient(env.DB, "pic"))?.logo).toMatch(/^data:image\/png;base64,/);
    const u = await seedUser(); const b = new TestBrowser(); await signIn(b, u);
    const src = (await (await b.get("/account")).text()).match(/<img [^>]*src="(\/apps\/pic\/logo\?v=[0-9a-f]{12})"/)![1];
    const logo = await new TestBrowser().get(src);
    expect(logo.headers.get("content-type")).toBe("image/png");
    expect(logo.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
    expect(new Uint8Array(await logo.arrayBuffer())).toEqual(PNG);
    expect((await new TestBrowser().get("/apps/pic/logo?v=old")).headers.get("cache-control")).toBe("public, max-age=60");
  });
  it("SVG logos are served sandboxed; GIFs and files over 64 KB are refused", async () => {
    const a = await adminBrowser(); const g = await createGroup(env.DB, { name: "ss" });
    const fields = { client_id: "vec", name: "Vec", redirect_uris: "https://vec.example.test/cb", group_id: g.id };
    await a.postMultipart("/admin/clients", clientForm(fields, { bytes: SVG, type: "image/svg+xml", name: "logo.svg" }));
    const svg = await new TestBrowser().get("/apps/vec/logo");
    expect(svg.headers.get("content-type")).toBe("image/svg+xml");
    expect(svg.headers.get("content-security-policy")).toContain("sandbox");
    expect(svg.headers.get("content-security-policy")).toContain("default-src 'none'");
    const gif = await a.postMultipart("/admin/clients", clientForm({ ...fields, client_id: "gif" }, { bytes: new Uint8Array([71, 73, 70, 56]), type: "image/gif", name: "a.gif" }));
    expect(gif.headers.get("location")).toBe("/admin/clients?notice=invalid-logo");
    const big = await a.postMultipart("/admin/clients", clientForm({ ...fields, client_id: "big" }, { bytes: new Uint8Array(65 * 1024), type: "image/png", name: "a.png" }));
    expect(big.headers.get("location")).toBe("/admin/clients?notice=invalid-logo");
    expect(await getClient(env.DB, "gif")).toBeNull();
    expect((await new TestBrowser().get("/apps/nope/logo")).status).toBe(404);
  });
  it("editing keeps the logo unless removed, and can switch an app to everyone", async () => {
    const a = await adminBrowser(); const g = await createGroup(env.DB, { name: "ss" });
    const fields = { name: "Pic", redirect_uris: "https://pic.example.test/cb", group_id: g.id };
    await a.postMultipart("/admin/clients", clientForm({ ...fields, client_id: "pic" }, { bytes: PNG, type: "image/png", name: "l.png" }));
    await a.postMultipart("/admin/clients/pic", clientForm({ ...fields, everyone: "1", launch_url: "https://pic.example.test/" }));
    expect(await getClient(env.DB, "pic")).toMatchObject({ everyone: true, launchUrl: "https://pic.example.test/" });
    expect((await getClient(env.DB, "pic"))?.logo).toBeTruthy();
    await a.postMultipart("/admin/clients/pic", clientForm({ ...fields, remove_logo: "1" }));
    expect(await getClient(env.DB, "pic")).toMatchObject({ logo: null, everyone: false, launchUrl: null });
  });
  it("API creates an everyone app with a launch URL", async () => {
    const admin = await seedUser({ admin: true }); const { key } = await createApiKey(env.DB, { ownerId: admin.id, label: "k" });
    const g = await createGroup(env.DB, { name: "ss" });
    const r = await exports.default.fetch(new Request(`${env.ISSUER}/api/v1/apps`, {
      method: "POST", headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
      body: JSON.stringify({ client_id: "api-app", name: "A", redirect_uris: ["https://a.example.test/cb"], group_id: g.id, everyone: true, launch_url: "https://a.example.test/" }),
    }));
    expect(r.status).toBe(201);
    expect((await r.json<{ app: Record<string, unknown> }>()).app).toMatchObject({ everyone: true, launch_url: "https://a.example.test/", has_logo: false });
  });
});
it("UI: the group field sits in a wrapper the everyone checkbox hides", async () => {
  const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true })); await createGroup(env.DB, { name: "ss" });
  const body = await (await b.get("/admin/clients")).text();
  expect(body).toMatch(/<div class="auth-group-field">.*name="group_id"/s);
  expect(body).toContain('name="everyone"');
});
