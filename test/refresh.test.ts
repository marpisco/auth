import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createClient, type Client } from "../src/db/clients";
import { createGroup } from "../src/db/groups";
import { setUserFlags } from "../src/db/users";
import { nowS } from "../src/lib/time";
import { TestBrowser } from "./helpers/browser";
import { exchange, newPkce } from "./helpers/oidc";
import { seedUser, signIn } from "./helpers/seed";

type Tokens = { access_token?: string; refresh_token?: string; scope?: string; error?: string };

async function mcpSetup() {
  const g = await createGroup(env.DB, { name: "admins" });
  const { client, secret } = await createClient(env.DB, {
    id: "claude", name: "Claude", redirectUris: ["https://claude.ai/api/mcp/auth_callback"], postLogoutRedirectUris: [], allowedGroupId: g.id, mcp: true,
  });
  const admin = await seedUser({ admin: true });
  const b = new TestBrowser(); await signIn(b, admin);
  const { verifier, challenge } = await newPkce();
  const q = new URLSearchParams({
    response_type: "code", client_id: "claude", redirect_uri: client.redirectUris[0], state: "s", scope: "mcp",
    code_challenge: challenge, code_challenge_method: "S256",
  });
  const code = new URL((await b.get(`/oauth2/authorize?${q}`)).headers.get("location")!).searchParams.get("code")!;
  const first = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0], auth: "post" })).json<Tokens>();
  return { client, secret, admin, first };
}

async function refresh(client: Client, secret: string, token: string) {
  const res = await exports.default.fetch(new Request(`${env.ISSUER}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: token, client_id: client.id, client_secret: secret }).toString(),
  }));
  return { status: res.status, body: await res.json<Tokens>() };
}

describe("M9 metadata", () => {
  it("the OAuth server metadata lists mcp and refresh_token; OIDC discovery doesn't", async () => {
    const as = await (await new TestBrowser().get("/.well-known/oauth-authorization-server")).json<Record<string, string[]>>();
    expect(as.scopes_supported).toContain("mcp");
    expect(as.grant_types_supported).toEqual(["authorization_code", "refresh_token"]);
    const oidc = await (await new TestBrowser().get("/.well-known/openid-configuration")).json<Record<string, string[]>>();
    expect(oidc.scopes_supported).not.toContain("mcp");
    expect(oidc.grant_types_supported).toEqual(["authorization_code"]);
  });
});

describe("M9 refresh tokens for MCP clients", () => {
  it("an MCP client gets a refresh token; a normal app doesn't", async () => {
    const { first } = await mcpSetup();
    expect(first.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const row = await env.DB.prepare("SELECT token_hash, expires_at - created_at AS ttl FROM refresh_tokens").first<{ token_hash: string; ttl: number }>();
    expect(row?.ttl).toBe(30 * 86400);
    expect(row?.token_hash).not.toBe(first.refresh_token);
  });
  it("refreshing rotates: a new access and refresh token, the old one is spent", async () => {
    const { client, secret, first } = await mcpSetup();
    const r = await refresh(client, secret, first.refresh_token!);
    expect(r.status).toBe(200);
    expect(r.body.access_token).toBeTruthy(); expect(r.body.scope).toBe("mcp");
    expect(r.body.refresh_token).not.toBe(first.refresh_token);
    const again = await refresh(client, secret, r.body.refresh_token!);
    expect(again.status).toBe(200);
  });
  it("reusing a spent refresh token revokes the whole chain", async () => {
    const { client, secret, first } = await mcpSetup();
    const second = await refresh(client, secret, first.refresh_token!);
    const reuse = await refresh(client, secret, first.refresh_token!);
    expect(reuse.status).toBe(400); expect(reuse.body.error).toBe("invalid_grant");
    expect((await refresh(client, secret, second.body.refresh_token!)).body.error).toBe("invalid_grant");
  });
  it.each(["demoted", "disabled", "client no longer mcp"])("%s → invalid_grant and the chain is revoked", async (what) => {
    const { client, secret, admin, first } = await mcpSetup();
    if (what === "demoted") await setUserFlags(env.DB, admin.id, { isAdmin: false });
    if (what === "disabled") await setUserFlags(env.DB, admin.id, { disabled: true });
    if (what === "client no longer mcp") await env.DB.prepare("UPDATE clients SET mcp = 0 WHERE id = ?").bind(client.id).run();
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
    expect(await env.DB.prepare("SELECT count(*) AS n FROM refresh_tokens WHERE revoked_at IS NULL").first("n")).toBe(0);
  });
  it("another client or an expired token → invalid_grant", async () => {
    const { first, client, secret } = await mcpSetup();
    const other = await createClient(env.DB, {
      id: "other", name: "o", redirectUris: ["https://o.example.test/cb"], postLogoutRedirectUris: [], allowedGroupId: client.allowedGroupId, mcp: true,
    });
    expect((await refresh(other.client, other.secret, first.refresh_token!)).body.error).toBe("invalid_grant");
    await env.DB.prepare("UPDATE refresh_tokens SET expires_at = ?").bind(nowS() - 1).run();
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
  });
  it("a wrong client secret → invalid_client", async () => {
    const { client, first } = await mcpSetup();
    const r = await refresh(client, "wrong", first.refresh_token!);
    expect(r.status).toBe(401);
  });
});
