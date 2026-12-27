import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { hashToken } from "../src/lib/tokens";
import { TestBrowser } from "./helpers/browser";
import { authorizeUrl, exchange, newPkce } from "./helpers/oidc";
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

// prompt and max_age (OIDC Core 3.1.2.1, errors 3.1.2.6).
const ageSession = (id: string, seconds: number) =>
  env.DB.prepare("UPDATE sessions SET created_at = created_at - ? WHERE id = ?").bind(seconds, id).run();
const errorOf = (r: Response) => {
  expect(r.status).toBe(302);
  const loc = new URL(r.headers.get("location")!);
  expect(loc.origin + loc.pathname).toBe("https://ss.nvld.dev/auth/callback");
  expect(loc.searchParams.get("code")).toBeNull();
  expect(loc.searchParams.get("iss")).toBe(env.ISSUER);
  return { error: loc.searchParams.get("error"), state: loc.searchParams.get("state") };
};
const signinTarget = (r: Response) => {
  expect(r.status).toBe(302);
  const loc = new URL(r.headers.get("location")!, env.ISSUER);
  expect(loc.pathname).toBe("/signin");
  return loc;
};

it("prompt=none signed out → login_required to the client, never the sign-in page", async () => {
  const { client } = await seedClient();
  const r = await new TestBrowser().get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "st", extra: { prompt: "none" } }));
  expect(errorOf(r)).toEqual({ error: "login_required", state: "st" });
});
it("prompt=none with a session → code, no UI", async () => {
  const { client, b } = await member();
  const loc = new URL((await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { prompt: "none" } }))).headers.get("location")!);
  expect(loc.searchParams.get("code")).toBeTruthy();
});
it("prompt=none for a user outside the client's group → access_denied, no page", async () => {
  const { client } = await seedClient(); const b = new TestBrowser(); await signIn(b, await seedUser());
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "st", extra: { prompt: "none" } }));
  expect(errorOf(r)).toEqual({ error: "access_denied", state: "st" });
  expect(await env.DB.prepare("SELECT count(*) AS n FROM auth_codes").first("n")).toBe(0);
});
it.each(["none login", "login none"])("prompt='%s' → invalid_request", async (prompt) => {
  const { client, b } = await member();
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "st", extra: { prompt } }));
  expect(errorOf(r)).toEqual({ error: "invalid_request", state: "st" });
});
it.each(["-1", "abc", "1.5", "", " 5", "99999999999"])("max_age='%s' → invalid_request", async (maxAge) => {
  const { client, b } = await member();
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "st", extra: { max_age: maxAge } }));
  expect(errorOf(r)).toEqual({ error: "invalid_request", state: "st" });
});
it("prompt=none on an unregistered redirect_uri → 400 page, never redirects", async () => {
  const { client } = await seedClient();
  const r = await new TestBrowser().get(authorizeUrl(client, { challenge: (await newPkce()).challenge, redirectUri: "https://evil.example/cb", extra: { prompt: "none" } }));
  expect(r.status).toBe(400); expect(r.headers.get("location")).toBeNull();
});
it("max_age within the session's age → code", async () => {
  const { client } = await seedClient(); const b = new TestBrowser(); const sid = await signIn(b, await seedUser({ groups: ["ss"] }));
  await ageSession(sid, 100);
  const loc = new URL((await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { max_age: "300" } }))).headers.get("location")!);
  expect(loc.searchParams.get("code")).toBeTruthy();
});
it("max_age older than the session → sign-in again, then the flow continues without the max_age loop", async () => {
  const { client } = await seedClient(); const b = new TestBrowser(); const sid = await signIn(b, await seedUser({ groups: ["ss"] }));
  await ageSession(sid, 600);
  const url = authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { max_age: "300" } });
  const loc = signinTarget(await b.get(url));
  expect(loc.searchParams.get("reauth")).toBe("1");
  const returnTo = loc.searchParams.get("return_to")!;
  expect(returnTo.startsWith("/oauth2/authorize?")).toBe(true);
  expect(new URLSearchParams(returnTo.split("?")[1]).has("max_age")).toBe(false);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM auth_codes").first("n")).toBe(0);
  // The sign-in page shows the prompt instead of bouncing the signed-in user straight back.
  const page = await b.get(`${loc.pathname}${loc.search}`);
  expect(page.status).toBe(200); expect(await page.text()).toContain("data-passkey-form");
});
it("max_age=0 always asks to sign in again", async () => {
  const { client, b } = await member();
  signinTarget(await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { max_age: "0" } })));
});
it("max_age with prompt=none and an old session → login_required", async () => {
  const { client } = await seedClient(); const b = new TestBrowser(); const sid = await signIn(b, await seedUser({ groups: ["ss"] }));
  await ageSession(sid, 600);
  const r = await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, state: "st", extra: { max_age: "300", prompt: "none" } }));
  expect(errorOf(r)).toEqual({ error: "login_required", state: "st" });
});
it("prompt=login with a session → sign-in again; the return_to drops prompt=login", async () => {
  const { client, b } = await member();
  const loc = signinTarget(await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { prompt: "login" } })));
  expect(loc.searchParams.get("reauth")).toBe("1");
  expect(new URLSearchParams(loc.searchParams.get("return_to")!.split("?")[1]).has("prompt")).toBe(false);
});
it("the code carries the session's sign-in time as auth_time", async () => {
  const { client } = await seedClient(); const b = new TestBrowser(); const sid = await signIn(b, await seedUser({ groups: ["ss"] }));
  await ageSession(sid, 100);
  const created = await env.DB.prepare("SELECT created_at FROM sessions WHERE id = ?").bind(sid).first<number>("created_at");
  const loc = new URL((await b.get(authorizeUrl(client, { challenge: (await newPkce()).challenge, extra: { max_age: "300" } }))).headers.get("location")!);
  expect(await env.DB.prepare("SELECT auth_time FROM auth_codes WHERE code_hash = ?").bind(await hashToken(loc.searchParams.get("code")!)).first("auth_time")).toBe(created);
});

it("a wildcard redirect URI returns the code to the exact address that asked, and the token call must repeat it", async () => {
  const { client, secret } = await seedClient({ redirectUris: ["https://*-ss.nvld.workers.dev/auth/callback"] });
  const b = new TestBrowser(); const user = await seedUser({}); await signIn(b, user);
  await env.DB.prepare("INSERT INTO memberships (user_id, group_id, created_at) VALUES (?, ?, 0)").bind(user.id, client.allowedGroupId).run();
  const pkce = await newPkce(); const redirectUri = "https://a62bdbce-ss.nvld.workers.dev/auth/callback";
  const code = async () => new URL((await b.get(authorizeUrl(client, { challenge: pkce.challenge, redirectUri }))).headers.get("location")!);
  const back = await code();
  expect(back.origin + back.pathname).toBe(redirectUri);
  const token = (c: URL, uri: string) => exchange({ code: c.searchParams.get("code")!, client, secret, verifier: pkce.verifier, redirectUri: uri });
  expect((await token(back, redirectUri)).status).toBe(200);
  expect((await token(await code(), "https://other-ss.nvld.workers.dev/auth/callback")).status).toBe(400);
  const evil = await b.get(authorizeUrl(client, { challenge: pkce.challenge, redirectUri: "https://evil.example/-ss.nvld.workers.dev/auth/callback" }));
  expect(evil.status).toBe(400); expect(evil.headers.get("location")).toBeNull();
});
