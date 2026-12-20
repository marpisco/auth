import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/server";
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
