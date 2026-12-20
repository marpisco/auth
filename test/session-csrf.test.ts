import { DESIGN_VERSION } from "@marpisco/design";
import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createSession, deleteSession, sessionCookie } from "../src/db/sessions";
import { setUserFlags } from "../src/db/users";
import { nowS } from "../src/lib/time";
import { hashToken } from "../src/lib/tokens";
import { TestBrowser } from "./helpers/browser";
import { seedUser, signIn } from "./helpers/seed";

it("POST without CSRF token → 403, with wrong Origin → 403, with both → 303", async () => {
  const b = new TestBrowser(); const u = await seedUser(); await signIn(b, u);
  expect((await b.postForm("/signout", {}, { csrf: false })).status).toBe(403);
  expect((await b.postForm("/signout", {}, { origin: "https://evil.example" })).status).toBe(403);
  expect((await b.postForm("/signout", {}, { origin: null })).status).toBe(403);
  const ok = await b.postForm("/signout", {});
  expect(ok.status).toBe(303);
  expect(ok.headers.get("location")).toBe("/signin");
  expect(b.cookie("__Host-session")).toBeUndefined();
});
it("POST with a form content type and an unparseable body → 403, not 500", async () => {
  const b = new TestBrowser(); const u = await seedUser(); await signIn(b, u);
  const r = await b.send("/signout", {
    method: "POST",
    headers: { "Content-Type": "multipart/form-data; boundary=x", Origin: new URL(b.base).origin },
    body: "this is not a multipart body",
  });
  expect(r.status).toBe(403);
});
it("revoked session no longer signs in", async () => {
  const b = new TestBrowser(); const u = await seedUser(); const sid = await signIn(b, u);
  expect((await b.get("/")).headers.get("location")).toBe("/account");
  await deleteSession(env.DB, sid);
  expect((await b.get("/")).headers.get("location")).toBe("/signin");
});
it("disabled user's session is ignored", async () => {
  const b = new TestBrowser(); const u = await seedUser(); await signIn(b, u);
  await setUserFlags(env.DB, u.id, { disabled: true });
  expect((await b.get("/")).headers.get("location")).toBe("/signin");
});
it("expired session is ignored", async () => {
  const b = new TestBrowser(); const u = await seedUser(); const sid = await signIn(b, u);
  await env.DB.prepare("UPDATE sessions SET expires_at = ? WHERE id = ?").bind(nowS() - 1, sid).run();
  expect((await b.get("/")).headers.get("location")).toBe("/signin");
});
it("session cookie attributes", async () => {
  const { token } = await createSession(env.DB, (await seedUser()).id, "ua");
  expect(sessionCookie(token)).toBe(`__Host-session=${token}; Max-Age=2592000; Path=/; Secure; HttpOnly; SameSite=Lax`);
  const row = await env.DB.prepare("SELECT token_hash FROM sessions").first<{ token_hash: string }>();
  expect(row?.token_hash).toBe(await hashToken(token));
});
it("unknown path → 404 page in the design, no-store", async () => {
  const r = await new TestBrowser().get("/nope");
  expect(r.status).toBe(404);
  expect(r.headers.get("cache-control")).toBe("no-store");
  expect(await r.text()).toContain(`/_design/${DESIGN_VERSION}/design.css`);
});
it("wrong method → 405", async () => {
  expect((await new TestBrowser().get("/signout")).status).toBe(405);
});
it("first visit issues the __Host-csrf cookie and puts the token in the page", async () => {
  const b = new TestBrowser(); const r = await b.get("/signin");
  const token = b.cookie("__Host-csrf");
  expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(await r.text()).toContain(`<meta name="csrf-token" content="${token}">`);
});
it("nav: sign out is a link-style button in an inline form, on the same line as the links", async () => {
  const b = new TestBrowser(); await signIn(b, await seedUser());
  const body = await (await b.get("/account")).text();
  const nav = body.match(/<nav aria-label="main">.*?<\/nav>/)![0];
  expect(nav).toMatch(/<a href="\/account">account<\/a> <form class="d-inline-form" action="\/signout" method="post">/);
  expect(nav).toContain('<button class="d-btn d-btn--link" type="submit">sign out</button>');
  expect(nav).toContain('name="csrf"');
});
