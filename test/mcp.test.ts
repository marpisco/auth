import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createApiKey } from "../src/db/apiKeys";
import { createClient } from "../src/db/clients";
import { createGroup, isMember } from "../src/db/groups";
import { getUser, getUserByLogin } from "../src/db/users";
import { TestBrowser } from "./helpers/browser";
import { exchange, newPkce } from "./helpers/oidc";
import { seedUser, signIn } from "./helpers/seed";

type Rpc = { jsonrpc: "2.0"; id?: number; result?: Record<string, unknown>; error?: { code: number; message: string } };

let rpcId = 0;
async function mcp(token: string | null, method: string, params: Record<string, unknown> = {}) {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "MCP-Protocol-Version": "2025-06-18",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await exports.default.fetch(
    new Request(`${env.ISSUER}/mcp`, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }) }),
  );
  return res;
}

/** Reads a JSON-RPC answer sent as JSON or as one SSE event. */
async function rpc(res: Response): Promise<Rpc> {
  const text = await res.text();
  if ((res.headers.get("content-type") ?? "").includes("text/event-stream")) {
    const data = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("");
    return JSON.parse(data) as Rpc;
  }
  return JSON.parse(text) as Rpc;
}

async function call(token: string, name: string, args: Record<string, unknown> = {}) {
  const r = await rpc(await mcp(token, "tools/call", { name, arguments: args }));
  if (r.error) throw new Error(r.error.message);
  const result = r.result as { content: { type: string; text: string }[]; isError?: boolean };
  return { isError: result.isError === true, data: JSON.parse(result.content[0].text) as Record<string, unknown> };
}

async function adminKey() {
  const admin = await seedUser({ admin: true, email: "root@x.test" });
  const { key } = await createApiKey(env.DB, { ownerId: admin.id, label: "mcp" });
  return { admin, key };
}

const TOOLS = [
  "add_member", "create_app", "create_group", "create_setup_link", "create_user", "list_apps", "list_groups",
  "list_sessions", "list_users", "remove_member", "revoke_session", "set_password_allowed", "update_user",
];

describe("MCP endpoint", () => {
  it("without a token → 401 pointing at the protected-resource metadata", async () => {
    const r = await mcp(null, "tools/list");
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toBe(
      `Bearer resource_metadata="${env.ISSUER}/.well-known/oauth-protected-resource/mcp"`,
    );
  });
  it("protected-resource and authorization-server metadata are published", async () => {
    const prm = await (await new TestBrowser().get("/.well-known/oauth-protected-resource/mcp")).json<Record<string, unknown>>();
    expect(prm).toMatchObject({ resource: `${env.ISSUER}/mcp`, authorization_servers: [env.ISSUER], scopes_supported: ["mcp"] });
    const as = await new TestBrowser().get("/.well-known/oauth-authorization-server");
    expect(as.headers.get("cache-control")).toBe("public, max-age=3600");
    expect(await as.json()).toMatchObject({ issuer: env.ISSUER, code_challenge_methods_supported: ["S256"] });
  });
  it("initialize and tools/list with an API key", async () => {
    const { key } = await adminKey();
    const init = await rpc(await mcp(key, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } }));
    expect(init.result).toMatchObject({ serverInfo: { name: "auth" } });
    const list = await rpc(await mcp(key, "tools/list"));
    const names = ((list.result as { tools: { name: string }[] }).tools).map((t) => t.name).sort();
    expect(names).toEqual(TOOLS);
  });
  it("a non-admin's key → 403", async () => {
    const u = await seedUser(); const { key } = await createApiKey(env.DB, { ownerId: u.id, label: "x" });
    expect((await mcp(key, "tools/list")).status).toBe(403);
  });
  it("every tool works through the protocol and writes are audited", async () => {
    const { key } = await adminKey();
    expect((await call(key, "list_users")).data.users).toHaveLength(1);
    const created = await call(key, "create_user", { email: "new@x.test", name: "New" });
    const userId = (created.data.user as { id: string }).id;
    expect(created.data.setup_url).toMatch(/\/setup\/[A-Za-z0-9_-]{43}$/);
    expect((await call(key, "update_user", { id: userId, name: "Renamed" })).data).toMatchObject({ user: { name: "Renamed" } });
    expect((await call(key, "create_setup_link", { user_id: userId })).data.setup_url).toBeTruthy();
    await call(key, "set_password_allowed", { user_id: userId, allowed: true });
    expect((await getUser(env.DB, userId))?.passwordAllowed).toBe(true);
    const group = (await call(key, "create_group", { name: "family" })).data.group as { id: string };
    expect((await call(key, "list_groups")).data.groups).toHaveLength(1);
    await call(key, "add_member", { group_id: group.id, user_id: userId });
    expect(await isMember(env.DB, userId, group.id)).toBe(true);
    await call(key, "remove_member", { group_id: group.id, user_id: userId });
    expect(await isMember(env.DB, userId, group.id)).toBe(false);
    const app = await call(key, "create_app", { client_id: "demo", name: "Demo", redirect_uris: ["https://demo.example.test/cb"], group_id: group.id });
    expect(app.data.client_secret).toBeTruthy();
    expect((await call(key, "list_apps")).data.apps).toHaveLength(1);
    const b = new TestBrowser(); const sid = await signIn(b, (await getUserByLogin(env.DB, "new"))!);
    expect(((await call(key, "list_sessions")).data.sessions as { id: string }[]).map((s) => s.id)).toContain(sid);
    await call(key, "revoke_session", { id: sid });
    expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(sid).first()).toBeNull();
    const actions = (await env.DB.prepare("SELECT action FROM audit_log ORDER BY id").all<{ action: string }>()).results.map((r) => r.action);
    expect(actions).toEqual([
      "user.create", "user.update:name", "setup_link.create", "user.update:password_allowed", "group.create", "member.add", "member.remove",
      "app.create", "session.revoke",
    ]);
  });
  it("a refused operation is a tool error, not a crash", async () => {
    const { admin, key } = await adminKey();
    const r = await call(key, "update_user", { id: admin.id, disabled: true });
    expect(r.isError).toBe(true);
    expect(String(r.data.message)).toContain("your own account");
  });

  describe("OAuth for an MCP client", () => {
    async function mcpClient() {
      const g = await createGroup(env.DB, { name: "admins" });
      return createClient(env.DB, {
        id: "claude", name: "Claude", redirectUris: ["https://claude.ai/api/mcp/auth_callback"], postLogoutRedirectUris: [],
        allowedGroupId: g.id, mcp: true,
      });
    }
    async function authorize(b: TestBrowser) {
      const { verifier, challenge } = await newPkce();
      const q = new URLSearchParams({
        response_type: "code", client_id: "claude", redirect_uri: "https://claude.ai/api/mcp/auth_callback", state: "s",
        code_challenge: challenge, code_challenge_method: "S256", scope: "mcp", resource: `${env.ISSUER}/mcp`,
      });
      return { res: await b.get(`/oauth2/authorize?${q}`), verifier };
    }
    it("an admin authorizes without openid/nonce; the access token works on /mcp", async () => {
      const { client, secret } = await mcpClient();
      const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true }));
      const { res, verifier } = await authorize(b);
      expect(res.status).toBe(302);
      const code = new URL(res.headers.get("location")!).searchParams.get("code")!;
      const t = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0], auth: "post" })).json<Record<string, string>>();
      expect(t.access_token).toBeTruthy(); expect(t.id_token).toBeUndefined(); expect(t.scope).toBe("mcp");
      expect((await mcp(t.access_token, "tools/list")).status).toBe(200);
    });
    it("M4: an MCP client's token without the mcp scope is refused on /mcp", async () => {
      const { client, secret } = await mcpClient();
      const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true }));
      const { verifier, challenge } = await newPkce();
      const q = new URLSearchParams({
        response_type: "code", client_id: "claude", redirect_uri: client.redirectUris[0], state: "s", nonce: "n",
        code_challenge: challenge, code_challenge_method: "S256", scope: "openid email",
      });
      const code = new URL((await b.get(`/oauth2/authorize?${q}`)).headers.get("location")!).searchParams.get("code")!;
      const t = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0] })).json<Record<string, string>>();
      expect(t.scope).toBe("openid email");
      expect((await mcp(t.access_token, "tools/list")).status).toBe(401);
    });
    it("M4: a normal app can't be given the mcp scope", async () => {
      const g = await createGroup(env.DB, { name: "ss" });
      const { client } = await createClient(env.DB, { id: "ss", name: "ss", redirectUris: ["https://ss.nvld.dev/auth/callback"], postLogoutRedirectUris: [], allowedGroupId: g.id });
      const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true, groups: ["ss"] }));
      const q = new URLSearchParams({
        response_type: "code", client_id: "ss", redirect_uri: client.redirectUris[0], state: "s", nonce: "n",
        code_challenge: (await newPkce()).challenge, code_challenge_method: "S256", scope: "openid mcp",
      });
      expect(new URL((await b.get(`/oauth2/authorize?${q}`)).headers.get("location")!).searchParams.get("error")).toBe("invalid_scope");
    });
    it("a non-admin is refused at authorize", async () => {
      await mcpClient();
      const b = new TestBrowser(); await signIn(b, await seedUser());
      const { res } = await authorize(b);
      expect(res.status).toBe(403); expect(res.headers.get("location")).toBeNull();
    });
    it("an access token of a normal (non-MCP) app is refused on /mcp", async () => {
      const g = await createGroup(env.DB, { name: "ss" });
      const { client, secret } = await createClient(env.DB, { id: "ss", name: "ss", redirectUris: ["https://ss.nvld.dev/auth/callback"], postLogoutRedirectUris: [], allowedGroupId: g.id });
      const u = await seedUser({ admin: true, groups: ["ss"] }); const b = new TestBrowser(); await signIn(b, u);
      const { verifier, challenge } = await newPkce();
      const r = await b.get(`/oauth2/authorize?${new URLSearchParams({ response_type: "code", client_id: "ss", redirect_uri: client.redirectUris[0], scope: "openid", state: "s", nonce: "n", code_challenge: challenge, code_challenge_method: "S256" })}`);
      const code = new URL(r.headers.get("location")!).searchParams.get("code")!;
      const t = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0] })).json<Record<string, string>>();
      expect((await mcp(t.access_token, "tools/list")).status).toBe(401);
    });
  });
});
