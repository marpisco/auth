import type { PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { insertPasskey, listPasskeys } from "../src/db/passkeys";
import { SoftAuthenticator } from "./helpers/authenticator";
import { TestBrowser } from "./helpers/browser";
import { enroll, seedUser, signIn } from "./helpers/seed";

const addOptions = async (b: TestBrowser) =>
  (await b.postJson("/account/passkeys/options", {})).json<PublicKeyCredentialCreationOptionsJSON>();

it("account page lists groups and passkeys, no-store", async () => {
  const u = await seedUser({ email: "a@x.test", name: "Ana", groups: ["ss"] }); const b = new TestBrowser(); await enroll(b, u);
  const r = await b.get("/account");
  expect(r.status).toBe(200); expect(r.headers.get("cache-control")).toBe("no-store");
  const body = await r.text();
  expect(body).toContain("a@x.test"); expect(body).toContain("ss"); expect(body).toContain('data-passkey="create"');
});
it("signed out → sign-in", async () => {
  expect((await new TestBrowser().get("/account")).headers.get("location")).toBe("/signin?return_to=%2Faccount");
});
it("adds a second passkey and removes the first", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u);
  const a2 = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const opts = await addOptions(b);
  expect(opts.excludeCredentials).toHaveLength(1);
  const added = await b.postJson("/account/passkeys/verify", { response: await a2.register(opts), name: "phone" });
  expect(added.status).toBe(200); expect(await added.json()).toEqual({ redirect: "/account?notice=added" });
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(2);
  const [first] = await listPasskeys(env.DB, u.id);
  expect((await b.postForm(`/account/passkeys/${first.id}/delete`, {})).headers.get("location")).toBe("/account?notice=removed");
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(1);
});
it("refuses to remove the last passkey", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u);
  const [only] = await listPasskeys(env.DB, u.id);
  expect((await b.postForm(`/account/passkeys/${only.id}/delete`, {})).headers.get("location")).toBe("/account?notice=last-passkey");
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(1);
  expect(await (await b.get("/account?notice=last-passkey")).text()).toContain("remove your only passkey. add another one first.");
});
it("cannot delete another user's passkey", async () => {
  const ua = await seedUser(); const ba = new TestBrowser(); await enroll(ba, ua);
  const ub = await seedUser(); const bb = new TestBrowser(); await enroll(bb, ub); await enroll(new TestBrowser(), ub);
  const [bPk] = await listPasskeys(env.DB, ub.id);
  expect((await ba.postForm(`/account/passkeys/${bPk.id}/delete`, {})).status).toBe(404);
  expect(await listPasskeys(env.DB, ub.id)).toHaveLength(2);
});
it("add-passkey challenge from user A cannot be completed in user B's session", async () => {
  const ua = await seedUser(); const ba = new TestBrowser(); await enroll(ba, ua);
  const ub = await seedUser(); const bb = new TestBrowser(); await enroll(bb, ub);
  const opts = await addOptions(ba);
  bb.setCookie("__Host-webauthn", ba.cookie("__Host-webauthn")!);
  const a2 = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  expect((await bb.postJson("/account/passkeys/verify", { response: await a2.register(opts), name: "x" })).status).toBe(400);
  expect(await listPasskeys(env.DB, ub.id)).toHaveLength(1);
  expect(await listPasskeys(env.DB, ua.id)).toHaveLength(1);
});
it("account page escapes the passkey name and ignores unknown notices", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u);
  await insertPasskey(env.DB, { userId: u.id, credentialId: "cred-x", publicKey: new Uint8Array([1]), counter: 0, transports: [], name: "<script>", backedUp: false });
  const body = await (await b.get("/account?notice=<b>hi</b>")).text();
  expect(body).toContain("&lt;script&gt;");
  expect(body).not.toContain("<script>");
  expect(body).not.toContain("<b>hi</b>");
});
it("notice keys that only exist on Object.prototype are ignored, not a 500", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u);
  for (const key of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
    const r = await b.get(`/account?notice=${key}`);
    expect(r.status, key).toBe(200);
    expect(await r.text(), key).not.toContain("undefined");
  }
});
it("removing a passkey signs out the user's other sessions, keeps this one", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u); await enroll(new TestBrowser(), u);
  const other = new TestBrowser(); const otherSid = await signIn(other, u);
  const [first] = await listPasskeys(env.DB, u.id);
  expect((await b.postForm(`/account/passkeys/${first.id}/delete`, {})).headers.get("location")).toBe("/account?notice=removed");
  expect(await env.DB.prepare("SELECT id FROM sessions WHERE id = ?").bind(otherSid).first()).toBeNull();
  expect((await other.get("/account")).headers.get("location")).toMatch(/^\/signin/);
  expect((await b.get("/account")).status).toBe(200);
});

// ---- issue #4: adding a passkey needs a recent passkey check ----
const REVERIFY_S = 300;
const ageVerification = (userId: string, seconds: number) =>
  env.DB.prepare("UPDATE sessions SET verified_at = verified_at - ? WHERE user_id = ?").bind(seconds, userId).run();
const reverifyOptions = async (b: TestBrowser) =>
  (await b.postJson("/account/reverify/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();

it("a session checked more than 5 minutes ago can't get add-passkey options", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u);
  await ageVerification(u.id, REVERIFY_S + 1);
  const r = await b.postJson("/account/passkeys/options", {});
  expect(r.status).toBe(403);
  expect(await r.json()).toMatchObject({ reverify: true });
  expect(b.cookie("__Host-webauthn")).toBeUndefined();
  const page = await (await b.get("/account")).text();
  expect(page).toContain('data-passkey="get"');
  expect(page).toContain('data-options="/account/reverify/options"');
  expect(page).not.toContain('data-passkey="create"');
});
it("a stale session can't finish adding a passkey with options fetched while fresh", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await enroll(b, u);
  const opts = await addOptions(b);
  await ageVerification(u.id, REVERIFY_S + 1);
  const a2 = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const r = await b.postJson("/account/passkeys/verify", { response: await a2.register(opts), name: "phone" });
  expect(r.status).toBe(403);
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(1);
});
it("a fresh passkey check lets a stale session add a passkey", async () => {
  const u = await seedUser(); const b = new TestBrowser(); const a1 = await enroll(b, u);
  await ageVerification(u.id, REVERIFY_S + 1);
  const ro = await reverifyOptions(b);
  expect(ro.userVerification).toBe("required");
  expect(ro.allowCredentials?.map((c) => c.id)).toEqual([a1.credentialId]);
  const v = await b.postJson("/account/reverify/verify", { response: await a1.authenticate(ro) });
  expect(v.status).toBe(200); expect(await v.json()).toEqual({ redirect: "/account?notice=verified" });
  expect(await (await b.get("/account?notice=verified")).text()).toContain('data-passkey="create"');
  const a2 = new SoftAuthenticator({ rpId: env.RP_ID, origin: env.ISSUER });
  const added = await b.postJson("/account/passkeys/verify", { response: await a2.register(await addOptions(b)), name: "phone" });
  expect(added.status).toBe(200);
  expect(await listPasskeys(env.DB, u.id)).toHaveLength(2);
});
it("re-verification refuses another user's passkey and a passkey without user verification", async () => {
  const ua = await seedUser(); const ba = new TestBrowser(); await enroll(ba, ua);
  const ub = await seedUser(); const bb = new TestBrowser(); const aB = await enroll(bb, ub);
  await ageVerification(ua.id, REVERIFY_S + 1);
  expect((await ba.postJson("/account/reverify/verify", { response: await aB.authenticate(await reverifyOptions(ba)) })).status).toBe(400);
  aB.uv = false;
  await ageVerification(ub.id, REVERIFY_S + 1);
  expect((await bb.postJson("/account/reverify/verify", { response: await aB.authenticate(await reverifyOptions(bb)) })).status).toBe(400);
  expect((await ba.postJson("/account/passkeys/options", {})).status).toBe(403);
  expect((await bb.postJson("/account/passkeys/options", {})).status).toBe(403);
});
it("a sign-in challenge can't be used to re-verify", async () => {
  const u = await seedUser(); const b = new TestBrowser(); const a1 = await enroll(b, u);
  await ageVerification(u.id, REVERIFY_S + 1);
  const so = await (await b.postJson("/signin/options", {})).json<PublicKeyCredentialRequestOptionsJSON>();
  expect((await b.postJson("/account/reverify/verify", { response: await a1.authenticate(so) })).status).toBe(400);
});
it("a stale session with no passkey is told to sign in again, and a fresh sign-in may add one", async () => {
  const u = await seedUser(); const b = new TestBrowser(); await signIn(b, u);
  await ageVerification(u.id, REVERIFY_S + 1);
  const page = await (await b.get("/account")).text();
  expect(page).toContain("sign out and sign in again, then add it within 5 minutes.");
  expect(page).not.toContain('data-passkey="');
  expect((await b.postJson("/account/passkeys/options", {})).status).toBe(403);
  const fresh = new TestBrowser(); await signIn(fresh, u);
  expect((await fresh.postJson("/account/passkeys/options", {})).status).toBe(200);
});
