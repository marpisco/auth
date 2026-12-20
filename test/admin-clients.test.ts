import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createClient, getClient, InvalidClientError, validateRedirectUri, verifyClientSecret } from "../src/db/clients";
import { createGroup } from "../src/db/groups";
import { hashToken } from "../src/lib/tokens";
import { TestBrowser } from "./helpers/browser";
import { seedClient, seedUser, signIn } from "./helpers/seed";

async function admin() {
  const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true })); return b;
}

it("creates client ss, shows the secret once, stores only its hash", async () => {
  const b = await admin();
  const g = await createGroup(env.DB, { name: "ss" });
  const r = await b.postForm("/admin/clients", { client_id: "ss", name: "screenshots",
    redirect_uris: "https://ss.nvld.dev/auth/callback", post_logout_redirect_uris: "https://ss.nvld.dev/", group_id: g.id });
  expect(r.status).toBe(200);
  const secret = (await r.text()).match(/data-secret="([A-Za-z0-9_-]{43})"/)![1];
  const c = (await getClient(env.DB, "ss"))!;
  expect(c).toMatchObject({ name: "screenshots", redirectUris: ["https://ss.nvld.dev/auth/callback"], postLogoutRedirectUris: ["https://ss.nvld.dev/"], allowedGroupId: g.id });
  expect(c.secretHash).toBe(await hashToken(secret));
  expect(await verifyClientSecret(c, secret)).toBe(true);
  const edit = await b.get("/admin/clients/ss");
  expect(edit.status).toBe(200);
  expect(await edit.text()).not.toContain(secret);
  expect(await (await b.get("/admin/clients")).text()).not.toContain(secret);
});
it.each(["http://ss.nvld.dev/cb", "https://ss.nvld.dev/cb#x", "https://u:p@ss.nvld.dev/cb", "/cb", "not a url", "javascript:alert(1)"])(
  "redirect URI %s is refused", (u) => expect(validateRedirectUri(u)).toBe(false));
it("http://localhost redirect is allowed for local dev", () => {
  expect(validateRedirectUri("http://localhost:8788/auth/callback")).toBe(true);
  expect(validateRedirectUri("http://127.0.0.1:8788/auth/callback")).toBe(true);
  expect(validateRedirectUri("https://ss.nvld.dev/auth/callback")).toBe(true);
});
it("createClient refuses bad input", async () => {
  const g = await createGroup(env.DB, { name: "ss" });
  const base = { id: "ss", name: "x", redirectUris: ["https://a.test/cb"], postLogoutRedirectUris: [], allowedGroupId: g.id };
  await expect(createClient(env.DB, { ...base, id: "SS!" })).rejects.toBeInstanceOf(InvalidClientError);
  await expect(createClient(env.DB, { ...base, redirectUris: [] })).rejects.toBeInstanceOf(InvalidClientError);
  await expect(createClient(env.DB, { ...base, redirectUris: ["http://a.test/cb"] })).rejects.toBeInstanceOf(InvalidClientError);
  await expect(createClient(env.DB, { ...base, allowedGroupId: "grp_nope" })).rejects.toBeInstanceOf(InvalidClientError);
  await createClient(env.DB, base);
  await expect(createClient(env.DB, base)).rejects.toBeInstanceOf(InvalidClientError);
});
it("rotating the secret invalidates the old one", async () => {
  const b = await admin(); const { client, secret } = await seedClient();
  const r = await b.postForm(`/admin/clients/${client.id}/secret`, {});
  const fresh = (await r.text()).match(/data-secret="([A-Za-z0-9_-]{43})"/)![1];
  const c = (await getClient(env.DB, client.id))!;
  expect(await verifyClientSecret(c, secret)).toBe(false);
  expect(await verifyClientSecret(c, fresh)).toBe(true);
});
it("update changes redirect URIs and group", async () => {
  const b = await admin(); const { client } = await seedClient(); const g2 = await createGroup(env.DB, { name: "family" });
  const r = await b.postForm(`/admin/clients/${client.id}`, { name: "ss2", redirect_uris: "https://ss.nvld.dev/a\r\nhttps://ss.nvld.dev/b\n", post_logout_redirect_uris: "", group_id: g2.id });
  expect(r.headers.get("location")).toBe(`/admin/clients/${client.id}?notice=updated`);
  expect(await getClient(env.DB, client.id)).toMatchObject({ name: "ss2", redirectUris: ["https://ss.nvld.dev/a", "https://ss.nvld.dev/b"], postLogoutRedirectUris: [], allowedGroupId: g2.id });
});
it("delete removes the client", async () => {
  const b = await admin(); const { client } = await seedClient();
  expect((await b.postForm(`/admin/clients/${client.id}/delete`, {})).headers.get("location")).toBe("/admin/clients?notice=deleted");
  expect(await getClient(env.DB, client.id)).toBeNull();
});
it("invalid client_id → notice, no row", async () => {
  const b = await admin(); const g = await createGroup(env.DB, { name: "ss" });
  const r = await b.postForm("/admin/clients", { client_id: "SS!", name: "x", redirect_uris: "https://ss.nvld.dev/cb", post_logout_redirect_uris: "", group_id: g.id });
  expect(r.status).toBe(303); expect(r.headers.get("location")).toBe("/admin/clients?notice=invalid-client");
  expect(await env.DB.prepare("SELECT count(*) AS n FROM clients").first("n")).toBe(0);
});
it("non-admin gets 403 on /admin/clients", async () => {
  const b = new TestBrowser(); await signIn(b, await seedUser());
  expect((await b.get("/admin/clients")).status).toBe(403);
});
const BAD_BODIES: [string, Record<string, string>, string | undefined][] = [
  ["garbage multipart", { "Content-Type": "multipart/form-data; boundary=x" }, "not a multipart body"],
  ["json", { "Content-Type": "application/json" }, '{"name":"x"}'],
  ["no content type", {}, undefined],
];
it.each(BAD_BODIES)("create with a %s body → validation notice, no row, not a 500", async (_n, type, body) => {
  const b = await admin();
  await b.get("/admin/clients");
  const r = await b.send("/admin/clients", { method: "POST", headers: { ...type, Origin: new URL(b.base).origin, "X-CSRF-Token": b.cookie("__Host-csrf")! }, body });
  expect(r.status).toBe(303);
  expect(r.headers.get("location")).toMatch(/^\/admin\/clients\?notice=invalid-/);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM clients").first("n")).toBe(0);
});
it.each(BAD_BODIES)("update with a %s body → validation notice, client unchanged, not a 500", async (_n, type, body) => {
  const b = await admin(); const { client } = await seedClient();
  await b.get("/admin/clients");
  const r = await b.send(`/admin/clients/${client.id}`, { method: "POST", headers: { ...type, Origin: new URL(b.base).origin, "X-CSRF-Token": b.cookie("__Host-csrf")! }, body });
  expect(r.status).toBe(303);
  expect(r.headers.get("location")).toMatch(new RegExp(`^/admin/clients/${client.id}\\?notice=invalid-`));
  expect(await getClient(env.DB, client.id)).toEqual(client);
});
