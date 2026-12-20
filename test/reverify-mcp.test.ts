import { env, exports } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createClient, getClient, type Client } from "../src/db/clients";
import { createGroup } from "../src/db/groups";
import { REVERIFY_WINDOW_S } from "../src/lib/guard";
import { TestBrowser } from "./helpers/browser";
import { exchange, getCode, newPkce } from "./helpers/oidc";
import { seedClient, seedUser, signIn } from "./helpers/seed";

// A stale (possibly stolen) session must not reach an MCP grant, which can mint setup links over /mcp.
const age = (userId: string) =>
  env.DB.prepare("UPDATE sessions SET verified_at = verified_at - ? WHERE user_id = ?").bind(REVERIFY_WINDOW_S + 1, userId).run();
const ADMIN_NOTICE = "/account?notice=reverify-admin";

async function mcpClient() {
  const g = await createGroup(env.DB, { name: "admins" });
  return createClient(env.DB, {
    id: "claude", name: "Claude", redirectUris: ["https://claude.ai/api/mcp/auth_callback"], postLogoutRedirectUris: [], allowedGroupId: g.id, mcp: true,
  });
}
async function authorizeMcp(b: TestBrowser, client: Client, extra: Record<string, string> = {}) {
  const { verifier, challenge } = await newPkce();
  const q = new URLSearchParams({
    response_type: "code", client_id: client.id, redirect_uri: client.redirectUris[0], state: "s", scope: "mcp",
    code_challenge: challenge, code_challenge_method: "S256", ...extra,
  });
  return { res: await b.get(`/oauth2/authorize?${q}`), verifier, path: `/oauth2/authorize?${q}` };
}

it("a stale admin session can't create, update or re-secret a client", async () => {
  const me = await seedUser({ admin: true }); const b = new TestBrowser(); await signIn(b, me);
  const g = await createGroup(env.DB, { name: "admins" });
  const { client } = await seedClient();
  await age(me.id);
  const create = await b.postForm("/admin/clients", {
    client_id: "thief", name: "thief", redirect_uris: "https://claude.ai/api/mcp/auth_callback", group_id: g.id, mcp: "1",
  });
  expect(create.status).toBe(303); expect(create.headers.get("location")).toBe(ADMIN_NOTICE);
  expect(await getClient(env.DB, "thief")).toBeNull();
  const update = await b.postForm(`/admin/clients/${client.id}`, {
    name: "renamed", redirect_uris: "https://evil.example/cb", group_id: g.id, mcp: "1",
  });
  expect(update.headers.get("location")).toBe(ADMIN_NOTICE);
  const rotate = await b.postForm(`/admin/clients/${client.id}/secret`, {});
  expect(rotate.headers.get("location")).toBe(ADMIN_NOTICE);
  expect(await getClient(env.DB, client.id)).toEqual(client);
  // delete is not gated: it removes access, it doesn't grant any
  expect((await b.postForm(`/admin/clients/${client.id}/delete`, {})).headers.get("location")).toBe("/admin/clients?notice=deleted");
});
it("a stale session is sent to sign in again before authorizing an MCP client, then completes without a loop", async () => {
  const { client } = await mcpClient();
  const me = await seedUser({ admin: true }); const b = new TestBrowser(); await signIn(b, me);
  await age(me.id);
  const { res, path } = await authorizeMcp(b, client);
  expect(res.status).toBe(302);
  expect(res.headers.get("location")).toBe(`/signin?return_to=${encodeURIComponent(path)}&reauth=1`);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM auth_codes").first("n")).toBe(0);
  // prompt=none can't show the sign-in: login_required.
  const none = new URL((await authorizeMcp(b, client, { prompt: "none" })).res.headers.get("location")!);
  expect(none.searchParams.get("error")).toBe("login_required");
  // A fresh sign-in (new session, fresh check) goes straight through.
  const fresh = new TestBrowser(); await signIn(fresh, me);
  const again = await authorizeMcp(fresh, client);
  expect(new URL(again.res.headers.get("location")!).searchParams.get("code")).toBeTruthy();
});
it("a stale session still gets a code for an ordinary OIDC app", async () => {
  const { client } = await seedClient(); const u = await seedUser({ groups: ["ss"] }); const b = new TestBrowser(); await signIn(b, u);
  await age(u.id);
  expect((await getCode(b, client)).code).toBeTruthy();
});
it("an existing MCP grant keeps refreshing without a browser session", async () => {
  const { client, secret } = await mcpClient();
  const me = await seedUser({ admin: true }); const b = new TestBrowser(); await signIn(b, me);
  const { res, verifier } = await authorizeMcp(b, client);
  const code = new URL(res.headers.get("location")!).searchParams.get("code")!;
  const first = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0], auth: "post" })).json<{ refresh_token: string }>();
  await age(me.id);
  const r = await exports.default.fetch(new Request(`${env.ISSUER}/oauth2/token`, {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: first.refresh_token, client_id: client.id, client_secret: secret }).toString(),
  }));
  expect(r.status).toBe(200);
});
