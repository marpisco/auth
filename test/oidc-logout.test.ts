import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { COOKIES } from "../src/config";
import { signJwt } from "../src/oidc/keys";
import { nowS } from "../src/lib/time";
import { TestBrowser } from "./helpers/browser";
import { exchange, getCode } from "./helpers/oidc";
import { seedClient, seedUser, signIn } from "./helpers/seed";

async function signedIn() {
  const { client, secret } = await seedClient(); const u = await seedUser({ groups: ["ss"] });
  const b = new TestBrowser(); const sid = await signIn(b, u); const c = await getCode(b, client);
  const t = await (await exchange({ code: c.code, client, secret, verifier: c.verifier, redirectUri: c.redirectUri })).json<{ id_token: string }>();
  return { b, u, sid, idToken: t.id_token };
}
const sessionExists = async (sid: string) => (await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(sid).first()) !== null;
const logoutUrl = (p: Record<string, string>) => `/oauth2/logout?${new URLSearchParams(p)}`;

it("valid hint for the signed-in user → session ended, redirect with state", async () => {
  const { b, sid, idToken } = await signedIn();
  const r = await b.get(logoutUrl({ id_token_hint: idToken, post_logout_redirect_uri: "https://ss.nvld.dev/", state: "z" }));
  expect(r.status).toBe(302); expect(r.headers.get("location")).toBe("https://ss.nvld.dev/?state=z");
  expect(r.headers.get("cache-control")).toBe("no-store");
  expect(await sessionExists(sid)).toBe(false);
  expect((await b.get("/")).headers.get("location")).toBe("/signin");
});
it("valid hint without a target → signed-out page", async () => {
  const { b, sid, idToken } = await signedIn();
  const r = await b.get(logoutUrl({ id_token_hint: idToken }));
  expect(r.status).toBe(200); expect(await r.text()).toContain("signed out");
  expect(await sessionExists(sid)).toBe(false);
});
it("unregistered post_logout_redirect_uri → 400, no redirect, session kept", async () => {
  const { b, sid, idToken } = await signedIn();
  const r = await b.get(logoutUrl({ id_token_hint: idToken, post_logout_redirect_uri: "https://evil.example/" }));
  expect(r.status).toBe(400); expect(r.headers.get("location")).toBeNull();
  expect(await sessionExists(sid)).toBe(true);
});
it("post_logout_redirect_uri without a known client → 400", async () => {
  const { b, sid } = await signedIn();
  expect((await b.get(logoutUrl({ post_logout_redirect_uri: "https://ss.nvld.dev/" }))).status).toBe(400);
  expect(await sessionExists(sid)).toBe(true);
});
it("invalid hint → 400", async () => {
  const { b, sid } = await signedIn();
  expect((await b.get(logoutUrl({ id_token_hint: "x.y.z" }))).status).toBe(400);
  expect(await sessionExists(sid)).toBe(true);
});
it("no hint while signed in → confirmation page, session kept until POST", async () => {
  const { b, sid } = await signedIn();
  const r = await b.get(logoutUrl({ client_id: "ss", post_logout_redirect_uri: "https://ss.nvld.dev/", state: "q" }));
  expect(r.status).toBe(200);
  expect(r.headers.get("content-security-policy")).toContain("form-action 'self' https://ss.nvld.dev");
  const body = await r.text();
  expect(body).toContain("sign out of auth?"); expect(body).toContain('action="/oauth2/logout"');
  expect(await sessionExists(sid)).toBe(true);
  const fields = { client_id: "ss", post_logout_redirect_uri: "https://ss.nvld.dev/", state: "q" };
  expect((await b.postForm("/oauth2/logout", fields, { csrf: false })).status).toBe(403);
  expect(await sessionExists(sid)).toBe(true);
  const ok = await b.postForm("/oauth2/logout", fields);
  expect(ok.status).toBe(303); expect(ok.headers.get("location")).toBe("https://ss.nvld.dev/?state=q");
  expect(await sessionExists(sid)).toBe(false);
});
it("POST with a bad target → 400, session kept", async () => {
  const { b, sid } = await signedIn();
  expect((await b.postForm("/oauth2/logout", { client_id: "ss", post_logout_redirect_uri: "https://evil.example/" })).status).toBe(400);
  expect(await sessionExists(sid)).toBe(true);
});
it("hint for another user does not end this session without confirmation", async () => {
  const { idToken } = await signedIn();
  const b2 = new TestBrowser(); const sid2 = await signIn(b2, await seedUser());
  const r = await b2.get(logoutUrl({ id_token_hint: idToken, post_logout_redirect_uri: "https://ss.nvld.dev/" }));
  expect(r.status).toBe(200); expect(await r.text()).toContain("sign out of auth?");
  expect(await sessionExists(sid2)).toBe(true);
});
it("hint from an earlier session of the same user → confirmation page, current session kept", async () => {
  const { u, idToken } = await signedIn();
  const b2 = new TestBrowser(); const sid2 = await signIn(b2, u);
  const r = await b2.get(logoutUrl({ id_token_hint: idToken, post_logout_redirect_uri: "https://ss.nvld.dev/" }));
  expect(r.status).toBe(200); expect(await r.text()).toContain("sign out of auth?");
  expect(await sessionExists(sid2)).toBe(true);
});
it("hint without a sid claim → confirmation page, session kept", async () => {
  const { b, u, sid } = await signedIn();
  const hint = await signJwt(env, { iss: env.ISSUER, aud: "ss", sub: u.id, iat: nowS(), exp: nowS() + 3600 }, "JWT");
  const r = await b.get(logoutUrl({ id_token_hint: hint, post_logout_redirect_uri: "https://ss.nvld.dev/" }));
  expect(r.status).toBe(200); expect(await r.text()).toContain("sign out of auth?");
  expect(await sessionExists(sid)).toBe(true);
});
it("ID token sid is not the session id or the session cookie", async () => {
  const { b, sid, idToken } = await signedIn();
  const claims = JSON.parse(atob(idToken.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  expect(typeof claims.sid).toBe("string");
  expect(claims.sid).not.toBe(sid);
  const cookie = b.cookie(COOKIES.session)!;
  expect(cookie).toBeTruthy();
  expect(claims.sid).not.toBe(cookie); expect(claims.sid).not.toContain(cookie);
});
it("expired hint from the current session is still accepted for logout", async () => {
  const { b, sid, idToken } = await signedIn();
  const claims = JSON.parse(atob(idToken.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  const hint = await signJwt(env, { ...claims, iat: nowS() - 7200, exp: nowS() - 3600 }, "JWT");
  const r = await b.get(logoutUrl({ id_token_hint: hint, post_logout_redirect_uri: "https://ss.nvld.dev/" }));
  expect(r.status).toBe(302); expect(r.headers.get("location")).toBe("https://ss.nvld.dev/");
  expect(await sessionExists(sid)).toBe(false);
});
it("no session → straight to the target", async () => {
  const { idToken } = await signedIn();
  const r = await new TestBrowser().get(logoutUrl({ id_token_hint: idToken, post_logout_redirect_uri: "https://ss.nvld.dev/", state: "s" }));
  expect(r.status).toBe(302); expect(r.headers.get("location")).toBe("https://ss.nvld.dev/?state=s");
});

it("a wildcard sign-out return address matches one host label only", async () => {
  const { client } = await seedClient({ id: "wild", postLogoutRedirectUris: ["https://*-ss.nvld.workers.dev/"] });
  const get = (uri: string) => new TestBrowser().get(logoutUrl({ client_id: client.id, post_logout_redirect_uri: uri }));
  expect((await get("https://a62bdbce-ss.nvld.workers.dev/")).headers.get("location")).toBe("https://a62bdbce-ss.nvld.workers.dev/");
  expect((await get("https://evil.example/-ss.nvld.workers.dev/")).status).toBe(400);
});
