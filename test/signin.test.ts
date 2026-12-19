import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { listPasskeys } from "../src/db/passkeys";
import { setUserFlags } from "../src/db/users";
import type { SoftAuthenticator } from "./helpers/authenticator";
import { TestBrowser } from "./helpers/browser";
import { enroll, seedUser, signIn } from "./helpers/seed";

const FAILED = { error: "sign-in failed. try again." };

async function signInWith(b: TestBrowser, a: SoftAuthenticator, body: object = {}, counter?: number) {
  const opts = await (await b.postJson("/signin/options", body)).json<PublicKeyCredentialRequestOptionsJSON>();
  return b.postJson("/signin/verify", { response: await a.authenticate(opts, { counter }), returnTo: "/account" });
}

it("sign-in page is an ssh prompt with an inline user box, no-store", async () => {
  const r = await new TestBrowser().get("/signin?return_to=/admin/users");
  expect(r.status).toBe(200);
  expect(r.headers.get("cache-control")).toBe("no-store");
  const body = await r.text();
  expect(body).toContain('<span class="d-prompt-id">guest@auth.example.test</span>');
  expect(body).toMatch(/<span class="d-prompt-cmd">ssh <\/span><span class="ssh-target"><input [^>]*class="ssh-user"/);
  const input = body.match(/<input [^>]*class="ssh-user"[^>]*>/)![0];
  for (const attr of ['autocomplete="username webauthn"', "autofocus", 'placeholder="user"', 'name="user"', 'size="4"'])
    expect(input).toContain(attr);
  expect(input).not.toContain("required");
  // The default SITE_NAME is the issuer's host (auth.example.test in tests).
  // A blinking block cursor drawn after the text (the native caret is hidden), then the host.
  expect(body).toMatch(/class="ssh-user"[^>]*><span class="ssh-cursor" aria-hidden="true"><\/span><span class="d-prompt-cmd">@auth.example.test<\/span>/);
  expect(body).toContain('data-passkey="get"');
  expect(body).toContain('<button class="ssh-enter" type="submit" aria-label="sign in">[enter]</button>');
  expect(body).toContain('value="/admin/users"');
  expect(body).toContain("# no passkey yet? ask the admin for a setup link.");
  expect(body).toContain("<noscript><p class=\"ssh-comment\"># this page needs JavaScript for passkeys.</p></noscript>");
  expect(body).toContain("data-ssh-log");
  expect(body).toContain('href="/auth.css"');
  expect(body).toContain('data-site="auth.example.test"');
});
it("discoverable sign-in creates a session", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u); const b = new TestBrowser();
  const r = await signInWith(b, a);
  expect(r.status).toBe(200); expect(await r.json()).toEqual({ redirect: "/account", name: "Test User" });
  expect(b.cookie("__Host-session")).toBeTruthy();
  expect(b.cookie("__Host-webauthn")).toBeUndefined();
  expect((await listPasskeys(env.DB, u.id))[0].lastUsedAt).not.toBeNull();
});
it("unknown email gives the same options shape as no email", async () => {
  const b = new TestBrowser();
  const o = await (await b.postJson("/signin/options", { email: "nobody@x.test" })).json<PublicKeyCredentialRequestOptionsJSON>();
  expect(o.allowCredentials ?? []).toEqual([]); expect(o.userVerification).toBe("required");
  const none = await (await b.postJson("/signin/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();
  expect(Object.keys(none).sort()).toEqual(Object.keys(o).sort());
});
it("known and unknown emails get the same answer: no allowCredentials (no enumeration, no credential ids)", async () => {
  const u = await seedUser({ email: "marco@x.test" }); await enroll(new TestBrowser(), u);
  const known = await (await new TestBrowser().postJson("/signin/options", { email: " MARCO@x.test " })).json<PublicKeyCredentialRequestOptionsJSON>();
  const unknown = await (await new TestBrowser().postJson("/signin/options", { email: "nobody@x.test" })).json<PublicKeyCredentialRequestOptionsJSON>();
  expect(known.allowCredentials ?? []).toEqual([]);
  expect(Object.keys(known).sort()).toEqual(Object.keys(unknown).sort());
  expect({ ...known, challenge: "" }).toEqual({ ...unknown, challenge: "" });
});
it("disabled user's email gives an empty list", async () => {
  const u = await seedUser({ email: "d@x.test" }); await enroll(new TestBrowser(), u);
  await setUserFlags(env.DB, u.id, { disabled: true });
  const o = await (await new TestBrowser().postJson("/signin/options", { email: "d@x.test" })).json<PublicKeyCredentialRequestOptionsJSON>();
  expect(o.allowCredentials ?? []).toEqual([]);
});
it("clone rule: synced 0/0 passes, non-increasing non-zero counter is refused", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u);
  expect((await signInWith(new TestBrowser(), a, {}, 0)).status).toBe(200);
  expect((await signInWith(new TestBrowser(), a, {}, 5)).status).toBe(200);
  const b = new TestBrowser();
  expect((await signInWith(b, a, {}, 5)).status).toBe(400);
  expect((await signInWith(b, a, {}, 0)).status).toBe(400);
  expect(b.cookie("__Host-session")).toBeUndefined();
  expect((await signInWith(new TestBrowser(), a, {}, 6)).status).toBe(200);
});
it("assertion without user verification is refused", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u);
  a.uv = false;
  const b = new TestBrowser(); const r = await signInWith(b, a);
  expect(r.status).toBe(400); expect(await r.json()).toEqual(FAILED);
  expect(b.cookie("__Host-session")).toBeUndefined();
});
it("disabled user cannot sign in", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u);
  await setUserFlags(env.DB, u.id, { disabled: true });
  const b = new TestBrowser(); const r = await signInWith(b, a);
  expect(r.status).toBe(400); expect(b.cookie("__Host-session")).toBeUndefined();
});
it("challenge is single use", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u); const b = new TestBrowser();
  const opts = await (await b.postJson("/signin/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();
  const body = { response: await a.authenticate(opts), returnTo: "/account" };
  const chl = b.cookie("__Host-webauthn")!;
  expect((await b.postJson("/signin/verify", body)).status).toBe(200);
  const replay = new TestBrowser(); replay.setCookie("__Host-webauthn", chl);
  const r = await replay.postJson("/signin/verify", body);
  expect(r.status).toBe(400); expect(replay.cookie("__Host-session")).toBeUndefined();
});
it("userHandle of another user is refused", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u); const b = new TestBrowser();
  const opts = await (await b.postJson("/signin/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();
  const response = await a.authenticate(opts);
  response.response.userHandle = btoa("usr_00000000000000000000000000").replace(/=+$/, "");
  expect((await b.postJson("/signin/verify", { response })).status).toBe(400);
});
it("no passkey / cancelled prompt: verify with no response → 400 and no session", async () => {
  const b = new TestBrowser(); await b.postJson("/signin/options", {});
  const r = await b.postJson("/signin/verify", {});
  expect(r.status).toBe(400); expect(await r.json()).toEqual(FAILED);
  expect(b.cookie("__Host-session")).toBeUndefined();
});
it("open redirect in returnTo falls back to /account", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u); const b = new TestBrowser();
  const opts = await (await b.postJson("/signin/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();
  const r = await b.postJson("/signin/verify", { response: await a.authenticate(opts), returnTo: "//evil.example" });
  expect(await r.json()).toEqual({ redirect: "/account", name: "Test User" });
});
it("returnTo keeps a local authorize URL", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u); const b = new TestBrowser();
  const opts = await (await b.postJson("/signin/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();
  const r = await b.postJson("/signin/verify", { response: await a.authenticate(opts), returnTo: "/oauth2/authorize?client_id=ss" });
  expect(await r.json()).toEqual({ redirect: "/oauth2/authorize?client_id=ss", name: "Test User" });
});
it("signed-in GET /signin goes to return_to", async () => {
  const b = new TestBrowser(); await signIn(b, await seedUser());
  const r = await b.get("/signin?return_to=/admin/users");
  expect(r.status).toBe(303); expect(r.headers.get("location")).toBe("/admin/users");
  expect((await b.get("/signin?return_to=https://evil.example/")).headers.get("location")).toBe("/account");
});
it("dot-segment tricks in return_to fall back to /account", async () => {
  const b = new TestBrowser(); await signIn(b, await seedUser());
  for (const v of ["/.//evil.example", "/a/..//evil.example", "/%2e//evil.example"])
    expect((await b.get(`/signin?return_to=${encodeURIComponent(v)}`)).headers.get("location")).toBe("/account");
});
it("signing in while signed in replaces the old session", async () => {
  const u = await seedUser(); const a = await enroll(new TestBrowser(), u);
  const b = new TestBrowser(); const oldSid = await signIn(b, await seedUser());
  expect((await signInWith(b, a)).status).toBe(200);
  expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(oldSid).first()).toBeNull();
});

describe("POST /signin/start", () => {
  const start = async (user: string) => {
    const r = await new TestBrowser().postJson("/signin/start", { user });
    expect(r.headers.get("cache-control")).toBe("no-store");
    return { status: r.status, body: await r.json<Record<string, unknown>>() };
  };
  it("passkey-only user (by username or email) → passkey", async () => {
    await seedUser({ email: "pk@x.test" });
    expect(await start("pk")).toEqual({ status: 200, body: { method: "passkey" } });
    expect(await start(" PK@x.test ")).toEqual({ status: 200, body: { method: "passkey" } });
  });
  it("unknown and disabled users get the password method, same shape", async () => {
    await seedUser({ email: "off@x.test", disabled: true });
    expect(await start("nobody")).toEqual({ status: 200, body: { method: "password" } });
    expect(await start("off")).toEqual({ status: 200, body: { method: "password" } });
  });
  it("needs the CSRF token like every form post", async () => {
    expect((await new TestBrowser().postJson("/signin/start", { user: "x" }, { csrf: false })).status).toBe(403);
  });
});
it("sign-in page has a use passkey button under the prompt", async () => {
  const body = await (await new TestBrowser().get("/signin")).text();
  expect(body).toMatch(/<button class="d-btn d-btn--primary" type="button" data-passkey="get" data-options="\/signin\/options" data-verify="\/signin\/verify">use passkey<\/button>/);
  expect(body).toContain('data-start="/signin/start"');
  // The ssh password line, hidden until /signin/start answers "password".
  expect(body).toMatch(/<form class="ssh-line" data-ssh-password="\/signin\/password" method="post" action="\/signin\/password" hidden>/);
  expect(body).toMatch(/<input [^>]*class="ssh-user ssh-pass" type="password" name="password" autocomplete="current-password"/);
  expect(body.indexOf("use passkey")).toBeGreaterThan(body.indexOf("@auth.example.test"));
});
it("M8: the ssh password form posts to /signin/password (no JS fallback leaks the password into a GET)", async () => {
  const body = await (await new TestBrowser().get("/signin")).text();
  expect(body).toMatch(/<form class="ssh-line" data-ssh-password="\/signin\/password" method="post" action="\/signin\/password" hidden>/);
});
