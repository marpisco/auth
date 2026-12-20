import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { getPasswordHash } from "../src/db/users";
import { REVERIFY_WINDOW_S } from "../src/lib/guard";
import { TestBrowser } from "./helpers/browser";
import { enroll, seedUser, signIn } from "./helpers/seed";

// A stale stolen admin session must not mint a permanent credential (setup link, API key, new user) either.
const age = (userId: string) =>
  env.DB.prepare("UPDATE sessions SET verified_at = verified_at - ? WHERE user_id = ?").bind(REVERIFY_WINDOW_S + 1, userId).run();
const count = async (table: string) => (await env.DB.prepare(`SELECT count(*) AS n FROM ${table}`).first<{ n: number }>())!.n;
const ADMIN_NOTICE = "/account?notice=reverify-admin";

it("a stale admin session can't create setup links, users or API keys", async () => {
  const me = await seedUser({ admin: true }); const b = new TestBrowser(); await enroll(b, me);
  const other = await seedUser();
  await age(me.id);
  const links = await count("setup_links");
  for (const [path, form] of [
    [`/admin/users/${me.id}/setup-link`, {}],
    [`/admin/users/${other.id}/setup-link`, {}],
    ["/admin/users", { email: "new@x.test", name: "New", admin: "1" }],
    ["/admin/api-keys", { label: "stolen" }],
  ] as const) {
    const r = await b.postForm(path, form);
    expect(r.status).toBe(303);
    expect(r.headers.get("location")).toBe(ADMIN_NOTICE);
  }
  expect(await count("setup_links")).toBe(links);
  expect(await count("api_keys")).toBe(0);
  expect(await env.DB.prepare("SELECT 1 FROM users WHERE email = 'new@x.test'").first()).toBeNull();
  const page = await (await b.get(ADMIN_NOTICE)).text();
  expect(page).toContain("confirm it&#39;s you with a passkey first, then go back and try again.");
  expect(page).toContain('data-options="/account/reverify/options"');
});
it("a fresh admin session can create setup links and API keys", async () => {
  const me = await seedUser({ admin: true }); const b = new TestBrowser(); await signIn(b, me);
  expect(await (await b.postForm(`/admin/users/${me.id}/setup-link`, {})).text()).toMatch(/\/setup\/[A-Za-z0-9_-]+/);
  expect((await b.postForm("/admin/api-keys", { label: "ok" })).status).toBe(200);
  expect(await count("api_keys")).toBe(1);
});
it("a reverify assertion is bound to the session that asked for it", async () => {
  const u = await seedUser(); const b = new TestBrowser(); const a1 = await enroll(b, u);
  const b2 = new TestBrowser(); await signIn(b2, u);
  await age(u.id);
  const o = await (await b.postJson("/account/reverify/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();
  b2.setCookie("__Host-webauthn", b.cookie("__Host-webauthn")!);
  expect((await b2.postJson("/account/reverify/verify", { response: await a1.authenticate(o) })).status).toBe(400);
  expect((await b2.postJson("/account/passkeys/options", {})).status).toBe(403);
});
it("the first password needs a recent check, not just a recent sign-in", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u);
  await env.DB.prepare("UPDATE users SET password_allowed = 1 WHERE id = ?").bind(u.id).run();
  await env.DB.prepare("UPDATE sessions SET verified_at = verified_at - 400 WHERE user_id = ?").bind(u.id).run();
  const r = await b.postForm("/account/password", { password: "thief-password-123", confirm: "thief-password-123" });
  expect(r.headers.get("location")).toBe("/account?notice=password-reauth");
  expect(await getPasswordHash(env.DB, u.id)).toBeNull();
  const page = await (await b.get("/account?notice=password-reauth")).text();
  expect(page).toContain("to set a first password, confirm it&#39;s you with a passkey above (or sign out and sign in again), then set it within 5 minutes.");
  expect(page).toContain("to set a first password, confirm it's you first (see passkey add).");
  expect(page).not.toContain('name="password"');
});
it("the stale add-passkey 403 tells a user with no passkey to sign in again", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await signIn(b, u); await age(u.id);
  expect(await (await b.postJson("/account/passkeys/options", {})).json()).toMatchObject({
    error: "sign out and sign in again, then add the passkey within 5 minutes.", reverify: true,
  });
  const p = await seedUser(); const bp = new TestBrowser(); await enroll(bp, p); await age(p.id);
  expect(await (await bp.postJson("/account/passkeys/options", {})).json()).toMatchObject({
    error: "confirm it's you first: reload the page and use your passkey.",
  });
});
