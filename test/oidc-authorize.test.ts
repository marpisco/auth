import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { hashToken } from "../src/lib/tokens";
import { TestBrowser } from "./helpers/browser";
import { authorizeUrl, newPkce } from "./helpers/oidc";
import { seedClient, seedUser, signIn } from "./helpers/seed";

async function member() {
  const { client } = await seedClient(); const b = new TestBrowser(); await signIn(b, await seedUser({ groups: ["ss"] }));
  return { client, b };
}

it("issues a code bound to client, user, redirect, nonce and challenge", async () => {
  const { client } = await seedClient(); const u = await seedUser({ groups: ["ss"] });
  const b = new TestBrowser(); await signIn(b, u); const { challenge } = await newPkce();
  const r = await b.get(authorizeUrl(client, { challenge, state: "s1", nonce: "n1" }));
  expect(r.status).toBe(302);
  expect(r.headers.get("cache-control")).toBe("no-store");
  const loc = new URL(r.headers.get("location")!);
  expect(loc.origin + loc.pathname).toBe("https://ss.nvld.dev/auth/callback");
  expect(loc.searchParams.get("state")).toBe("s1");
  expect(loc.searchParams.get("iss")).toBe(env.ISSUER);
  const row = await env.DB.prepare("SELECT * FROM auth_codes WHERE code_hash = ?").bind(await hashToken(loc.searchParams.get("code")!)).first<Record<string, number | string>>();
  expect(row).toMatchObject({ client_id: "ss", user_id: u.id, nonce: "n1", code_challenge: challenge, scope: "openid email profile groups" });
  expect(Number(row!.expires_at) - Number(row!.created_at)).toBe(60);
});
it("existing query in the redirect URI is kept", async () => {
  const { client } = await seedClient({ redirectUris: ["https://ss.nvld.dev/cb?app=1"] });
  const b = new TestBrowser(); await signIn(b, await seedUser({ groups: ["ss"] }));
  const loc = new URL((await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge }))).headers.get("location")!);
  expect(loc.searchParams.get("app")).toBe("1"); expect(loc.searchParams.get("code")).toBeTruthy();
});
it("user not in the client's group → 403 page, no redirect, no code", async () => {
  const { client } = await seedClient(); const b = new TestBrowser(); await signIn(b, await seedUser());
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge }));
  expect(r.status).toBe(403); expect(r.headers.get("location")).toBeNull();
  expect(r.headers.get("cache-control")).toBe("no-store");
  const body = await r.text();
  expect(body).toContain("no access"); expect(body).toContain("<code>ss</code>");
  expect(body).toContain("ask the admin to add you.");
  expect(await env.DB.prepare("SELECT count(*) AS n FROM auth_codes").first("n")).toBe(0);
});
it.each(["https://ss.nvld.dev/auth/callback/", "https://SS.nvld.dev/auth/callback", "https://evil.example/cb", "https://ss.nvld.dev/auth/callback?x=1", ""])(
  "unregistered redirect_uri '%s' → 400 page, never redirects", async (uri) => {
    const { client, b } = await member();
    const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, redirectUri: uri }));
    expect(r.status).toBe(400); expect(r.headers.get("location")).toBeNull();
  });
it("unknown client → 400 page", async () => {
  const { client, b } = await member();
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { client_id: "nope" } }));
  expect(r.status).toBe(400); expect(r.headers.get("location")).toBeNull();
  expect(await r.text()).toContain("unknown app");
});
it.each([
  ["no PKCE", { code_challenge: "" }, "invalid_request"],
  ["short PKCE", { code_challenge: "abc" }, "invalid_request"],
  ["plain PKCE", { code_challenge_method: "plain" }, "invalid_request"],
  ["nonce over 512 chars", { nonce: "n".repeat(513) }, "invalid_request"],
  ["no openid scope", { scope: "email" }, "invalid_scope"],
  ["unknown scope", { scope: "openid admin" }, "invalid_scope"],
  ["token response type", { response_type: "token" }, "unsupported_response_type"],
])("%s → redirect with error", async (_n, extra, error) => {
  const { client, b } = await member();
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "st", extra }));
  expect(r.status).toBe(302);
  const loc = new URL(r.headers.get("location")!);
  expect(loc.origin + loc.pathname).toBe("https://ss.nvld.dev/auth/callback");
  expect(loc.searchParams.get("error")).toBe(error);
  expect(loc.searchParams.get("state")).toBe("st");
  expect(loc.searchParams.get("iss")).toBe(env.ISSUER);
  expect(loc.searchParams.get("code")).toBeNull();
});
it("no nonce (code flow, PKCE S256) → code issued, stored nonce empty", async () => {
  const { client, b } = await member();
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "st", nonce: "" }));
  const loc = new URL(r.headers.get("location")!);
  expect(loc.searchParams.get("error")).toBeNull();
  const code = loc.searchParams.get("code");
  expect(code).toBeTruthy(); expect(loc.searchParams.get("state")).toBe("st");
  expect(await env.DB.prepare("SELECT nonce FROM auth_codes WHERE code_hash = ?").bind(await hashToken(code!)).first("nonce")).toBe("");
});
it("no nonce and no PKCE → invalid_request", async () => {
  const { client, b } = await member();
  const r = await b.get(authorizeUrl(client, { challenge: "", state: "st", nonce: "", extra: { code_challenge_method: "" } }));
  const loc = new URL(r.headers.get("location")!);
  expect(loc.searchParams.get("error")).toBe("invalid_request"); expect(loc.searchParams.get("code")).toBeNull();
});
it("nonce of exactly 512 chars is accepted", async () => {
  const { client, b } = await member();
  const loc = new URL((await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, nonce: "n".repeat(512) }))).headers.get("location")!);
  expect(loc.searchParams.get("code")).toBeTruthy();
});
it("state of 900 chars (Cloudflare Access sends ~870) is accepted", async () => {
  const { client, b } = await member(); const state = "s".repeat(900);
  const loc = new URL((await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state }))).headers.get("location")!);
  expect(loc.searchParams.get("code")).toBeTruthy(); expect(loc.searchParams.get("state")).toBe(state);
});
it("state over 2048 chars → invalid_request without echoing state", async () => {
  const { client, b } = await member();
  const loc = new URL((await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "s".repeat(2049) }))).headers.get("location")!);
  expect(loc.searchParams.get("error")).toBe("invalid_request");
  expect(loc.searchParams.has("state")).toBe(false); expect(loc.searchParams.get("code")).toBeNull();
});
it("missing state → invalid_request without state", async () => {
  const { client, b } = await member();
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { state: "" } }));
  const loc = new URL(r.headers.get("location")!);
  expect(loc.searchParams.get("error")).toBe("invalid_request");
  expect(loc.searchParams.has("state")).toBe(false);
  expect(loc.searchParams.get("code")).toBeNull();
});
it("repeated parameter → 400 page", async () => {
  const { client, b } = await member();
  const r = await b.get(`${authorizeUrl(client, { challenge: (await newPkce()).challenge })}&client_id=ss`);
  expect(r.status).toBe(400); expect(r.headers.get("location")).toBeNull();
});
it("no session → sign-in with the full authorize URL as return_to", async () => {
  const { client } = await seedClient(); const url = authorizeUrl(client, { challenge: (await newPkce()).challenge });
  const r = await new TestBrowser().get(url);
  expect(r.status).toBe(302);
  const loc = new URL(r.headers.get("location")!, env.ISSUER);
  expect(loc.pathname).toBe("/signin"); expect(loc.searchParams.get("return_to")).toBe(url);
});
it("disabled user with a live session cookie is asked to sign in", async () => {
  const { client } = await seedClient(); const u = await seedUser({ groups: ["ss"] }); const b = new TestBrowser(); await signIn(b, u);
  await env.DB.prepare("UPDATE users SET disabled = 1 WHERE id = ?").bind(u.id).run();
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge }));
  expect(new URL(r.headers.get("location")!, env.ISSUER).pathname).toBe("/signin");
});
