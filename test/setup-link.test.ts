import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/server";
import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { listPasskeys } from "../src/db/passkeys";
import { consumeSetupLink, createSetupLink } from "../src/db/setupLinks";
import { nowS } from "../src/lib/time";
import { hashToken } from "../src/lib/tokens";
import { setUserFlags } from "../src/db/users";
import { SoftAuthenticator } from "./helpers/authenticator";
import { TestBrowser } from "./helpers/browser";
import { enroll, seedUser, signIn } from "./helpers/seed";

const options = async (b: TestBrowser, token: string) =>
  (await b.postJson(`/setup/${token}/options`, {})).json<PublicKeyCredentialCreationOptionsJSON>();

it("setup link enrolls a passkey, signs the user in, and works once", async () => {
  const u = await seedUser(); const { token } = await createSetupLink(env.DB, u.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const page = await b.get(`/setup/${token}`);
  expect(page.status).toBe(200);
  expect(page.headers.get("cache-control")).toBe("no-store");
  const pageBody = await page.text();
  expect(pageBody).toContain('data-passkey="create"');
  expect(pageBody).toContain("ssh-keygen -t passkey");
  const opts = await options(b, token);
  expect(opts.authenticatorSelection).toMatchObject({ residentKey: "required", userVerification: "required" });
  expect(opts.attestation).toBe("none");
  const done = await b.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "laptop" });
  expect(done.status).toBe(200);
  expect(await done.json()).toEqual({ redirect: "/account" });
  expect(b.cookie("__Host-session")).toBeTruthy();
  expect(b.cookie("__Host-webauthn")).toBeUndefined();
  const pks = await listPasskeys(env.DB, u.id);
  expect(pks).toHaveLength(1);
  expect(pks[0]).toMatchObject({ name: "laptop", credentialId: a.credentialId, counter: 0 });
  expect((await new TestBrowser().get(`/setup/${token}`)).status).toBe(410);            // reused
});
it("expired setup link → 410 on page, options and verify", async () => {
  const u = await seedUser(); const { token, link } = await createSetupLink(env.DB, u.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const opts = await options(b, token);
  await env.DB.prepare("UPDATE setup_links SET expires_at = ? WHERE id = ?").bind(nowS() - 1, link.id).run();
  expect((await b.get(`/setup/${token}`)).status).toBe(410);
  expect((await b.postJson(`/setup/${token}/options`, {})).status).toBe(410);
  expect((await b.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "x" })).status).toBe(410);
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(0);
});
it("wrong token → 410", async () => {
  expect((await new TestBrowser().get(`/setup/${"x".repeat(43)}`)).status).toBe(410);
});
it("link used between options and verify → 410, no passkey stored", async () => {
  const u = await seedUser(); const { token, link } = await createSetupLink(env.DB, u.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const opts = await options(b, token);
  await consumeSetupLink(env.DB, link.id, nowS());
  expect((await b.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "x" })).status).toBe(410);
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(0);
});
it("user disabled between options and verify → 410, nothing stored, link still unused", async () => {
  const u = await seedUser(); const { token, link } = await createSetupLink(env.DB, u.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const opts = await options(b, token);
  await setUserFlags(env.DB, u.id, { disabled: true });
  expect((await b.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "x" })).status).toBe(410);
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(0);
  expect(b.cookie("__Host-session")).toBeUndefined();
  expect(await env.DB.prepare("SELECT count(*) AS n FROM sessions WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
  expect(await env.DB.prepare("SELECT used_at FROM setup_links WHERE id = ?").bind(link.id).first("used_at")).toBeNull();
});
it("registration without user verification is refused", async () => {
  const u = await seedUser(); const { token } = await createSetupLink(env.DB, u.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER, uv: false });
  const opts = await options(b, token);
  const r = await b.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "x" });
  expect(r.status).toBe(400); expect(b.cookie("__Host-session")).toBeUndefined();
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(0);
});
it("wrong origin in clientData is refused", async () => {
  const u = await seedUser(); const { token } = await createSetupLink(env.DB, u.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: "https://evil.example" });
  const opts = await options(b, token);
  const r = await b.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "x" });
  expect(r.status).toBe(400); expect(b.cookie("__Host-session")).toBeUndefined();
});
it("verify without the challenge cookie → 400", async () => {
  const u = await seedUser(); const { token } = await createSetupLink(env.DB, u.id, "cli");
  const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const opts = await options(new TestBrowser(), token);
  const fresh = new TestBrowser();
  const r = await fresh.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "x" });
  expect(r.status).toBe(400); expect(fresh.cookie("__Host-session")).toBeUndefined();
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(0);
});
it("challenge from another user's setup link is refused", async () => {
  const u1 = await seedUser(); const u2 = await seedUser();
  const l1 = await createSetupLink(env.DB, u1.id, "cli"); const l2 = await createSetupLink(env.DB, u2.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const opts = await options(b, l1.token);
  expect((await b.postJson(`/setup/${l2.token}/verify`, { response: await a.register(opts), name: "x" })).status).toBe(400);
  expect(await listPasskeys(env.DB, u2.id)).toHaveLength(0);
});
it("setup while signed in as someone else switches the session to the link's user", async () => {
  const other = await seedUser({ email: "o@x.test" }); const b = new TestBrowser(); const oldSid = await signIn(b, other);
  const u = await seedUser(); await enroll(b, u);
  expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(oldSid).first()).toBeNull();
  const row = await env.DB.prepare("SELECT user_id FROM sessions WHERE token_hash = ?").bind(await hashToken(b.cookie("__Host-session")!)).first("user_id");
  expect(row).toBe(u.id);
});
it("setup page escapes the user's name", async () => {
  const u = await seedUser({ name: "<script>x</script>" }); const { token } = await createSetupLink(env.DB, u.id, "cli");
  const body = await (await new TestBrowser().get(`/setup/${token}`)).text();
  expect(body).not.toContain("<script>x</script>");
  expect(body).toContain("&lt;script&gt;");
});
it("a failing passkey insert leaves the setup link unused", async () => {
  const u = await seedUser(); const { token, link } = await createSetupLink(env.DB, u.id, "cli");
  const b = new TestBrowser(); const a = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const opts = await options(b, token);
  await env.DB.prepare("CREATE TRIGGER fail_pk BEFORE INSERT ON passkeys BEGIN SELECT RAISE(ABORT, 'insert failed'); END").run();
  try {
    const r = await b.postJson(`/setup/${token}/verify`, { response: await a.register(opts), name: "x" });
    expect(r.status).toBe(500);
  } finally {
    await env.DB.prepare("DROP TRIGGER fail_pk").run();
  }
  expect(await env.DB.prepare("SELECT used_at FROM setup_links WHERE id = ?").bind(link.id).first("used_at")).toBeNull();
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(0);
  expect(b.cookie("__Host-session")).toBeUndefined();
});
