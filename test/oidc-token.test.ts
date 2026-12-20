import { env, exports } from "cloudflare:workers";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from "jose";
import { expect, it } from "vitest";
import { getGroupByName, removeMember } from "../src/db/groups";
import { setUserFlags } from "../src/db/users";
import { nowS } from "../src/lib/time";
import { TestBrowser } from "./helpers/browser";
import { exchange, getCode, newPkce } from "./helpers/oidc";
import { seedClient, seedUser, signIn } from "./helpers/seed";

type Tokens = { access_token: string; id_token: string; token_type: string; expires_in: number; scope: string };

async function flow(auth: "basic" | "post" = "basic") {
  const { client, secret } = await seedClient(); const u = await seedUser({ email: "m@x.test", name: "Marco", groups: ["ss"] });
  const b = new TestBrowser(); await signIn(b, u); const c = await getCode(b, client);
  return { client, secret, u, c, res: await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri, auth }) };
}
async function member() {
  const { client, secret } = await seedClient(); const u = await seedUser({ groups: ["ss"] }); const b = new TestBrowser(); await signIn(b, u);
  return { client, secret, u, c: await getCode(b, client) };
}
const jwks = async () => createLocalJWKSet(await (await new TestBrowser().get("/oauth2/jwks")).json<JSONWebKeySet>());

it.each(["basic", "post"] as const)("client_secret_%s: ID token has C2 claims and echoes the nonce", async (auth) => {
  const { u, c, res } = await flow(auth);
  expect(res.status).toBe(200); expect(res.headers.get("cache-control")).toBe("no-store"); expect(res.headers.get("pragma")).toBe("no-cache");
  const t = await res.json<Tokens>(); expect(t).toMatchObject({ token_type: "Bearer", expires_in: 3600, scope: "openid email profile groups" });
  const { payload, protectedHeader } = await jwtVerify(t.id_token, await jwks());
  expect(protectedHeader).toMatchObject({ alg: "ES256", typ: "JWT" }); expect(protectedHeader.kid).toBeTruthy();
  expect(payload).toMatchObject({ iss: env.ISSUER, aud: "ss", sub: u.id, nonce: c.nonce, email: "m@x.test", email_verified: true, name: "Marco", groups: ["ss"] });
  expect(payload.exp! - payload.iat!).toBe(3600);
  const at = await jwtVerify(t.access_token, await jwks());
  expect(at.protectedHeader.typ).toBe("at+jwt");
  expect(at.payload).toMatchObject({ iss: env.ISSUER, aud: "ss", client_id: "ss", sub: u.id, scope: "openid email profile groups" });
  expect(at.payload.jti).toBeTruthy();
});
it("scope openid only → only sub in claims", async () => {
  const { client, secret } = await seedClient(); const u = await seedUser({ groups: ["ss"] }); const b = new TestBrowser(); await signIn(b, u);
  const { verifier, challenge } = await newPkce();
  const r = await b.get(`/oauth2/authorize?response_type=code&client_id=ss&redirect_uri=${encodeURIComponent(client.redirectUris[0])}&scope=openid&state=s&nonce=n&code_challenge=${challenge}&code_challenge_method=S256`);
  const code = new URL(r.headers.get("location")!).searchParams.get("code")!;
  const t = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0] })).json<Tokens>();
  const { payload } = await jwtVerify(t.id_token, await jwks());
  expect(payload.email).toBeUndefined(); expect(payload.groups).toBeUndefined(); expect(payload.sub).toBe(u.id);
});
it("no nonce at authorize → ID token has no nonce claim", async () => {
  const { client, secret } = await seedClient(); const u = await seedUser({ groups: ["ss"] }); const b = new TestBrowser(); await signIn(b, u);
  const { verifier, challenge } = await newPkce();
  const r = await b.get(`/oauth2/authorize?response_type=code&client_id=ss&redirect_uri=${encodeURIComponent(client.redirectUris[0])}&scope=openid&state=s&code_challenge=${challenge}&code_challenge_method=S256`);
  const code = new URL(r.headers.get("location")!).searchParams.get("code")!;
  const t = await (await exchange({ code, client, secret, verifier, redirectUri: client.redirectUris[0] })).json<Tokens>();
  const { payload } = await jwtVerify(t.id_token, await jwks());
  expect(payload.sub).toBe(u.id); expect("nonce" in payload).toBe(false);
});
it("PKCE mismatch → invalid_grant", async () => {
  const { client, secret, c } = await member(); const other = await newPkce();
  const r = await exchange({ code: c.code, client, secret, verifier: other.verifier, redirectUri: c.redirectUri });
  expect(r.status).toBe(400); expect(await r.json()).toEqual({ error: "invalid_grant" });
  expect(r.headers.get("cache-control")).toBe("no-store");
});
it("reused code → invalid_grant on the second use", async () => {
  const { client, secret, c } = await member();
  expect((await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri })).status).toBe(200);
  const r = await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri });
  expect(r.status).toBe(400); expect(await r.json()).toEqual({ error: "invalid_grant" });
});
it("expired code → invalid_grant", async () => {
  const { client, secret, c } = await member();
  await env.DB.prepare("UPDATE auth_codes SET expires_at = ?").bind(nowS() - 1).run();
  expect(await (await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri })).json()).toEqual({ error: "invalid_grant" });
});
it("redirect_uri different from the one at authorize → invalid_grant", async () => {
  const { client, secret, c } = await member();
  expect(await (await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: "https://ss.nvld.dev/other" })).json()).toEqual({ error: "invalid_grant" });
});
it("wrong client secret → 401 invalid_client with WWW-Authenticate for Basic", async () => {
  const { client, c } = await member();
  const r = await exchange({ code: c.code, client, secret: "wrong", verifier: c.verifier, redirectUri: c.redirectUri });
  expect(r.status).toBe(401); expect(await r.json()).toEqual({ error: "invalid_client" });
  expect(r.headers.get("www-authenticate")).toContain("Basic");
  const p = await exchange({ code: c.code, client, secret: "wrong", verifier: c.verifier, redirectUri: c.redirectUri, auth: "post" });
  expect(p.status).toBe(401); expect(p.headers.get("www-authenticate")).toBeNull();
});
it("code issued to client A cannot be redeemed (or burned) by client B", async () => {
  const { client, secret, c } = await member();
  const other = await seedClient({ id: "other", redirectUris: ["https://ss.nvld.dev/auth/callback"] });
  const r = await exchange({ code: c.code, client: other.client, secret: other.secret, verifier: c.verifier, redirectUri: c.redirectUri });
  expect(r.status).toBe(400); expect(await r.json()).toEqual({ error: "invalid_grant" });
  expect((await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri })).status).toBe(200);
});
it("both Basic and client_secret in body → invalid_request", async () => {
  const { client, secret, c } = await member();
  const form = new URLSearchParams({ grant_type: "authorization_code", code: c.code, redirect_uri: c.redirectUri, code_verifier: c.verifier, client_id: "ss", client_secret: secret });
  const r = await exports.default.fetch(new Request(`${env.ISSUER}/oauth2/token`, {
    method: "POST", body: form.toString(),
    headers: { "Content-Type": "application/x-www-form-urlencoded", Authorization: `Basic ${btoa(`ss:${secret}`)}` },
  }));
  expect(r.status).toBe(400); expect(await r.json()).toEqual({ error: "invalid_request" });
});
it("unsupported grant type and missing verifier", async () => {
  const { client, secret, c } = await member();
  const send = (fields: Record<string, string>) => exports.default.fetch(new Request(`${env.ISSUER}/oauth2/token`, {
    method: "POST", body: new URLSearchParams({ client_id: "ss", client_secret: secret, ...fields }).toString(),
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
  }));
  expect(await (await send({ grant_type: "refresh_token", code: c.code })).json()).toEqual({ error: "unsupported_grant_type" });
  expect(await (await send({ grant_type: "authorization_code", code: c.code, redirect_uri: c.redirectUri })).json()).toEqual({ error: "invalid_request" });
  expect(client.id).toBe("ss");
});
it.each(["removed from group", "disabled"])("user %s between authorize and token → invalid_grant", async (what) => {
  const { client, secret, u, c } = await member();
  if (what === "disabled") await setUserFlags(env.DB, u.id, { disabled: true });
  else await removeMember(env.DB, (await getGroupByName(env.DB, "ss"))!.id, u.id);
  const r = await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri });
  expect(r.status).toBe(400); expect(await r.json()).toEqual({ error: "invalid_grant" });
});
it("userinfo returns claims for the access token; ID token is not accepted as access token", async () => {
  const { u, res } = await flow(); const t = await res.json<Tokens>();
  const ok = await new TestBrowser().get("/oauth2/userinfo", { Authorization: `Bearer ${t.access_token}` });
  expect(ok.status).toBe(200); expect(ok.headers.get("cache-control")).toBe("no-store");
  expect(await ok.json()).toMatchObject({ sub: u.id, email: "m@x.test", name: "Marco", groups: ["ss"] });
  const bad = await new TestBrowser().get("/oauth2/userinfo", { Authorization: `Bearer ${t.id_token}` });
  expect(bad.status).toBe(401); expect(bad.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
  expect((await new TestBrowser().get("/oauth2/userinfo")).status).toBe(401);
});
it("userinfo by POST works without CSRF", async () => {
  const { res } = await flow(); const t = await res.json<Tokens>();
  const r = await exports.default.fetch(new Request(`${env.ISSUER}/oauth2/userinfo`, { method: "POST", headers: { Authorization: `Bearer ${t.access_token}` } }));
  expect(r.status).toBe(200);
});
it("userinfo for a disabled user → 401", async () => {
  const { u, res } = await flow(); const t = await res.json<Tokens>();
  await setUserFlags(env.DB, u.id, { disabled: true });
  expect((await new TestBrowser().get("/oauth2/userinfo", { Authorization: `Bearer ${t.access_token}` })).status).toBe(401);
});
it("userinfo after the user is removed from the app's group → 401 invalid_token", async () => {
  const { u, res } = await flow(); const t = await res.json<Tokens>();
  await removeMember(env.DB, (await getGroupByName(env.DB, "ss"))!.id, u.id);
  const r = await new TestBrowser().get("/oauth2/userinfo", { Authorization: `Bearer ${t.access_token}` });
  expect(r.status).toBe(401); expect(r.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
});
it("token endpoint needs no CSRF but rejects JSON bodies", async () => {
  const { secret, c } = await member();
  const r = await exports.default.fetch(new Request(`${env.ISSUER}/oauth2/token`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ grant_type: "authorization_code", code: c.code, client_id: "ss", client_secret: secret }),
  }));
  expect(r.status).toBe(400); expect(await r.json()).toEqual({ error: "invalid_request" });
});
it("token and userinfo answers set no cookies", async () => {
  const { res } = await flow(); const t = await res.json<Tokens>();
  expect(res.headers.getSetCookie()).toEqual([]);
  const r = await exports.default.fetch(new Request(`${env.ISSUER}/oauth2/userinfo`, { headers: { Authorization: `Bearer ${t.access_token}` } }));
  expect(r.headers.getSetCookie()).toEqual([]);
});
it("ID token carries auth_time: when the session signed in", async () => {
  const { client, secret } = await seedClient(); const u = await seedUser({ groups: ["ss"] }); const b = new TestBrowser();
  const sid = await signIn(b, u);
  await env.DB.prepare("UPDATE sessions SET created_at = created_at - 500 WHERE id = ?").bind(sid).run();
  const created = await env.DB.prepare("SELECT created_at FROM sessions WHERE id = ?").bind(sid).first<number>("created_at");
  const c = await getCode(b, client);
  const t = await (await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri })).json<Tokens>();
  const { payload } = await jwtVerify(t.id_token, await jwks());
  expect(payload.auth_time).toBe(created); expect(payload.iat! - created!).toBeGreaterThanOrEqual(500);
});
