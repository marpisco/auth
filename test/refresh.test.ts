import { env, exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createClient, type Client } from "../src/db/clients";
import { createGroup } from "../src/db/groups";
import { REFRESH_REUSE_GRACE_S } from "../src/config";
import { createApiKey } from "../src/db/apiKeys";
import { endGrantsForUser, issueRefreshToken, useRefreshToken } from "../src/db/refreshTokens";
import { deleteSessionsForUser } from "../src/db/sessions";
import { listPasskeys } from "../src/db/passkeys";
import { setPasswordAllowed, setUserFlags } from "../src/db/users";
import { nowS } from "../src/lib/time";
import { TestBrowser } from "./helpers/browser";
import { exchange, newPkce } from "./helpers/oidc";
import { enroll, seedUser, signIn } from "./helpers/seed";

type Tokens = { access_token?: string; refresh_token?: string; scope?: string; error?: string };

async function authorizeCode(b: TestBrowser, client: Client) {
  const { verifier, challenge } = await newPkce();
  const q = new URLSearchParams({
    response_type: "code", client_id: client.id, redirect_uri: client.redirectUris[0], state: "s", scope: "mcp",
    code_challenge: challenge, code_challenge_method: "S256",
  });
  const code = new URL((await b.get(`/oauth2/authorize?${q}`)).headers.get("location")!).searchParams.get("code")!;
  return { code, verifier };
}

async function mcpSetup() {
  const g = await createGroup(env.DB, { name: "admins" });
  const { client, secret } = await createClient(env.DB, {
    id: "claude", name: "Claude", redirectUris: ["https://claude.ai/api/mcp/auth_callback"], postLogoutRedirectUris: [], allowedGroupId: g.id, mcp: true,
  });
  const admin = await seedUser({ admin: true });
  const b = new TestBrowser(); const sid = await signIn(b, admin);
  const { verifier, challenge } = await newPkce();
  const q = new URLSearchParams({
    response_type: "code", client_id: "claude", redirect_uri: client.redirectUris[0], state: "s", scope: "mcp",
    code_challenge: challenge, code_challenge_method: "S256",
  });
  const code = new URL((await b.get(`/oauth2/authorize?${q}`)).headers.get("location")!).searchParams.get("code")!;
  const first = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0], auth: "post" })).json<Tokens>();
  return { client, secret, admin, first, b, sid };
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
  it("reusing a spent refresh token after the grace window revokes the whole chain", async () => {
    const { client, secret, first } = await mcpSetup();
    const second = await refresh(client, secret, first.refresh_token!);
    await env.DB.prepare("UPDATE refresh_tokens SET used_at = used_at - ? WHERE used_at IS NOT NULL").bind(REFRESH_REUSE_GRACE_S + 1).run();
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

const DAY = 86400;
const liveTokens = () => env.DB.prepare("SELECT count(*) AS n FROM refresh_tokens WHERE revoked_at IS NULL").first<number>("n");

function api(key: string, method: string, path: string, body?: unknown) {
  return exports.default.fetch(new Request(`${env.ISSUER}/api/v1${path}`, {
    method,
    headers: { Authorization: `Bearer ${key}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  }));
}

async function otherAdmin() {
  const root = await seedUser({ admin: true });
  const browser = new TestBrowser(); await signIn(browser, root);
  const { key } = await createApiKey(env.DB, { ownerId: root.id, label: "test" });
  return { browser, key };
}

describe("refresh grants end with the user's sessions", () => {
  it("removing a passkey revokes the user's refresh tokens", async () => {
    const { client, secret, admin, first } = await mcpSetup();
    const b = new TestBrowser(); await enroll(b, admin); await enroll(b, admin);
    const [pk] = await listPasskeys(env.DB, admin.id);
    expect((await b.postForm(`/account/passkeys/${pk.id}/delete`, {})).headers.get("location")).toBe("/account?notice=removed");
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
    expect(await liveTokens()).toBe(0);
  });
  it("setting a password revokes the user's refresh tokens", async () => {
    const { client, secret, admin, first, b } = await mcpSetup();
    await setPasswordAllowed(env.DB, admin.id, true);
    const pw = "a long enough password";
    expect((await b.postForm("/account/password", { password: pw, confirm: pw })).headers.get("location")).toBe("/account?notice=password-set");
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
  }, 30000);
  it.each(["disable", "unadmin", "password-revoke", "password-clear"])("admin page %s revokes them, even if undone before the next refresh", async (action) => {
    const { client, secret, admin, first } = await mcpSetup();
    const { browser } = await otherAdmin();
    await setPasswordAllowed(env.DB, admin.id, true);
    expect((await browser.postForm(`/admin/users/${admin.id}/${action}`, {})).status).toBe(303);
    await setUserFlags(env.DB, admin.id, { isAdmin: true, disabled: false });
    expect(await liveTokens()).toBe(0);
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
  });
  it("admin page revoking one of the user's sessions revokes them", async () => {
    const { client, secret, first, sid } = await mcpSetup();
    const { browser } = await otherAdmin();
    expect((await browser.postForm(`/admin/sessions/${sid}/revoke`, {})).status).toBe(303);
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
  });
  it.each([
    ["disabled", { disabled: true }],
    ["demoted", { admin: false }],
    ["password forbidden", { password_allowed: false }],
  ])("API: %s revokes them, even if undone before the next refresh", async (_what, patch) => {
    const { client, secret, admin, first } = await mcpSetup();
    const { key } = await otherAdmin();
    expect((await api(key, "PATCH", `/users/${admin.id}`, patch)).status).toBe(200);
    await setUserFlags(env.DB, admin.id, { isAdmin: true, disabled: false });
    expect(await liveTokens()).toBe(0);
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
  });
  it("API: revoking one of the user's sessions revokes them", async () => {
    const { client, secret, first, sid } = await mcpSetup();
    const { key } = await otherAdmin();
    expect((await api(key, "DELETE", `/sessions/${sid}`)).status).toBe(200);
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
  });
  it("signing out or another user's recovery leaves them alone", async () => {
    const { client, secret, first, b } = await mcpSetup();
    expect((await b.postForm("/signout", {})).status).toBe(303);
    const { browser } = await otherAdmin();
    const other = await seedUser(); const ob = new TestBrowser(); await signIn(ob, other);
    await browser.postForm(`/admin/users/${other.id}/disable`, {});
    expect((await refresh(client, secret, first.refresh_token!)).status).toBe(200);
  });
});

describe("refresh grant lifetime", () => {
  it("rotation keeps the family's first expiry instead of starting a new 30 days", async () => {
    const { client, secret, first } = await mcpSetup();
    await env.DB.prepare("UPDATE refresh_tokens SET created_at = created_at - ?1, expires_at = expires_at - ?1").bind(29 * DAY).run();
    const original = await env.DB.prepare("SELECT created_at, expires_at FROM refresh_tokens").first<{ created_at: number; expires_at: number }>();
    const r = await refresh(client, secret, first.refresh_token!);
    expect(r.status).toBe(200);
    const next = await env.DB.prepare("SELECT expires_at FROM refresh_tokens WHERE used_at IS NULL").first<number>("expires_at");
    expect(next).toBe(original!.expires_at);
    expect(next).toBeLessThanOrEqual(original!.created_at + 30 * DAY);
    await env.DB.prepare("UPDATE refresh_tokens SET expires_at = ?").bind(nowS() - 1).run();
    expect((await refresh(client, secret, r.body.refresh_token!)).body.error).toBe("invalid_grant");
  });
});

describe("refresh reuse grace window", () => {
  it("is 10 seconds", () => {
    expect(REFRESH_REUSE_GRACE_S).toBe(10);
  });
  it("two concurrent refreshes with one token: one 200, one invalid_grant, and the winner's token still works", async () => {
    const { client, secret, first } = await mcpSetup();
    const results = await Promise.all([refresh(client, secret, first.refresh_token!), refresh(client, secret, first.refresh_token!)]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
    const loser = results.find((r) => r.status === 400)!;
    expect(loser.body.error).toBe("invalid_grant"); expect(loser.body.refresh_token).toBeUndefined();
    const winner = results.find((r) => r.status === 200)!;
    expect((await refresh(client, secret, winner.body.refresh_token!)).status).toBe(200);
  });
  it("a retry within the window is refused without revoking the chain", async () => {
    const { client, secret, first } = await mcpSetup();
    const second = await refresh(client, secret, first.refresh_token!);
    await env.DB.prepare("UPDATE refresh_tokens SET used_at = used_at - ? WHERE used_at IS NOT NULL").bind(REFRESH_REUSE_GRACE_S - 2).run();
    expect((await refresh(client, secret, first.refresh_token!)).body.error).toBe("invalid_grant");
    expect((await refresh(client, secret, second.body.refresh_token!)).status).toBe(200);
  });
});

describe("pending codes and in-flight rotations end with the grant", () => {
  it("a code issued before the user's sessions end can't be exchanged after", async () => {
    const { client, secret, admin, b } = await mcpSetup();
    const { code, verifier } = await authorizeCode(b, client);
    await deleteSessionsForUser(env.DB, admin.id);
    const r = await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0], auth: "post" });
    expect(r.status).toBe(400); expect((await r.json<Tokens>()).error).toBe("invalid_grant");
    expect(await liveTokens()).toBe(0);
  });
  it("a code issued before a password change can't be exchanged after, even in the kept session", async () => {
    const { client, secret, admin, b } = await mcpSetup();
    await setPasswordAllowed(env.DB, admin.id, true);
    const { code, verifier } = await authorizeCode(b, client);
    const pw = "a long enough password";
    expect((await b.postForm("/account/password", { password: pw, confirm: pw })).headers.get("location")).toBe("/account?notice=password-set");
    const r = await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0], auth: "post" });
    expect((await r.json<Tokens>()).error).toBe("invalid_grant");
  }, 30000);
  it("an admin revoking one session ends the user's pending codes too", async () => {
    const { client, secret, b, sid } = await mcpSetup();
    const { code, verifier } = await authorizeCode(b, client);
    const { key } = await otherAdmin();
    expect((await api(key, "DELETE", `/sessions/${sid}`)).status).toBe(200);
    const r = await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0], auth: "post" });
    expect((await r.json<Tokens>()).error).toBe("invalid_grant");
  });
  it("a rotation whose family is revoked mid-flight issues nothing", async () => {
    const { client, secret, admin, first } = await mcpSetup();
    const now = nowS();
    const row = (await useRefreshToken(env.DB, first.refresh_token!, client.id, now))!;
    await endGrantsForUser(env.DB, admin.id, now);
    const next = await issueRefreshToken(env.DB, {
      clientId: client.id, userId: admin.id, scope: row.scope, familyId: row.family_id, expiresAt: row.expires_at, spentHash: row.token_hash, now,
    });
    expect(next).toBeNull();
    expect(await liveTokens()).toBe(0);
  });
});
