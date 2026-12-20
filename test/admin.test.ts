import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createGroup, getGroupByName, isMember, listGroups } from "../src/db/groups";
import { createSetupLink, setupLinkExists } from "../src/db/setupLinks";
import { createSession } from "../src/db/sessions";
import { getUser, getUserByEmail } from "../src/db/users";
import { hashToken } from "../src/lib/tokens";
import { TestBrowser } from "./helpers/browser";
import { seedUser, signIn } from "./helpers/seed";

async function admin() {
  const me = await seedUser({ admin: true, email: "admin@x.test", name: "Admin" }); const b = new TestBrowser(); await signIn(b, me);
  return { me, b };
}

it("non-admin gets 403 on every admin page", async () => {
  const b = new TestBrowser(); await signIn(b, await seedUser());
  for (const p of ["/admin/users", "/admin/groups", "/admin/setup-links", "/admin/sessions"])
    expect((await b.get(p)).status).toBe(403);
  expect((await b.postForm("/admin/groups", { name: "x" })).status).toBe(403);
  expect(await getGroupByName(env.DB, "x")).toBeNull();
});
it("signed-out admin URL → sign-in with return_to", async () => {
  expect((await new TestBrowser().get("/admin/users")).headers.get("location")).toBe("/signin?return_to=%2Fadmin%2Fusers");
});
it("admin pages render wide with no-store", async () => {
  const { b } = await admin();
  for (const p of ["/admin/users", "/admin/groups", "/admin/setup-links", "/admin/sessions"]) {
    const r = await b.get(p);
    expect(r.status).toBe(200); expect(r.headers.get("cache-control")).toBe("no-store");
    expect(await r.text()).toContain('<div class="auth-wide">');
  }
});
it("create user shows a setup link once and stores only its hash", async () => {
  const { b } = await admin();
  const r = await b.postForm("/admin/users", { email: " New@X.test", name: "New" });
  expect(r.status).toBe(200);
  const body = await r.text(); const url = body.match(/https:\/\/auth\.example\.test\/setup\/[A-Za-z0-9_-]{43}/)![0];
  expect(body).toContain("copy it now, it is shown only once");
  const token = url.split("/").pop()!;
  expect(await env.DB.prepare("SELECT 1 FROM setup_links WHERE token_hash = ?").bind(await hashToken(token)).first()).not.toBeNull();
  expect(await getUserByEmail(env.DB, "new@x.test")).toMatchObject({ name: "New", isAdmin: false });
  expect(await (await b.get("/admin/setup-links")).text()).not.toContain(token);
});
it("create admin user with the checkbox", async () => {
  const { b } = await admin();
  await b.postForm("/admin/users", { email: "second@x.test", name: "Second", admin: "1" });
  expect((await getUserByEmail(env.DB, "second@x.test"))?.isAdmin).toBe(true);
});
it("duplicate email → notice, not 500", async () => {
  const { b } = await admin();
  await b.postForm("/admin/users", { email: "dup@x.test", name: "A" });
  const r = await b.postForm("/admin/users", { email: " DUP@x.test", name: "B" });
  expect(r.status).toBe(303); expect(r.headers.get("location")).toBe("/admin/users?notice=duplicate-email");
});
it("invalid email → notice", async () => {
  const { b } = await admin();
  expect((await b.postForm("/admin/users", { email: "nope", name: "A" })).headers.get("location")).toBe("/admin/users?notice=invalid-user");
});
it("admin cannot disable or un-admin themselves", async () => {
  const { me, b } = await admin();
  expect((await b.postForm(`/admin/users/${me.id}/disable`, {})).headers.get("location")).toContain("notice=self");
  expect((await b.postForm(`/admin/users/${me.id}/unadmin`, {})).headers.get("location")).toContain("notice=self");
  expect((await getUser(env.DB, me.id))!).toMatchObject({ isAdmin: true, disabled: false });
});
it("admin/unadmin/enable another user", async () => {
  const { b } = await admin(); const u = await seedUser();
  await b.postForm(`/admin/users/${u.id}/admin`, {});
  expect((await getUser(env.DB, u.id))?.isAdmin).toBe(true);
  await b.postForm(`/admin/users/${u.id}/unadmin`, {});
  await b.postForm(`/admin/users/${u.id}/disable`, {});
  expect(await getUser(env.DB, u.id)).toMatchObject({ isAdmin: false, disabled: true });
  await b.postForm(`/admin/users/${u.id}/enable`, {});
  expect((await getUser(env.DB, u.id))?.disabled).toBe(false);
});
it("unknown user id → 404", async () => {
  const { b } = await admin();
  expect((await b.postForm("/admin/users/usr_nope/disable", {})).status).toBe(404);
});
it("disabling a user ends their sessions", async () => {
  const { b } = await admin(); const u = await seedUser(); const b2 = new TestBrowser(); await signIn(b2, u);
  expect((await b2.get("/")).headers.get("location")).toBe("/account");
  await b.postForm(`/admin/users/${u.id}/disable`, {});
  expect((await b2.get("/")).headers.get("location")).toBe("/signin");
  expect(await env.DB.prepare("SELECT count(*) AS n FROM sessions WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
});
it("disabling a user deletes their open setup links, keeps used ones", async () => {
  const { b } = await admin(); const u = await seedUser();
  const open = await createSetupLink(env.DB, u.id, "cli"); const used = await createSetupLink(env.DB, u.id, "cli");
  await env.DB.prepare("UPDATE setup_links SET used_at = ? WHERE id = ?").bind(1, used.link.id).run();
  await b.postForm(`/admin/users/${u.id}/disable`, {});
  await b.postForm(`/admin/users/${u.id}/enable`, {});
  expect(await setupLinkExists(env.DB, open.link.id)).toBe(false);
  expect(await setupLinkExists(env.DB, used.link.id)).toBe(true);
  expect((await new TestBrowser().get(`/setup/${open.token}`)).status).toBe(410);
});
it("no setup link for a disabled user", async () => {
  const { b } = await admin(); const u = await seedUser();
  await b.postForm(`/admin/users/${u.id}/disable`, {});
  const r = await b.postForm(`/admin/users/${u.id}/setup-link`, {});
  expect(r.status).toBe(303); expect(r.headers.get("location")).toBe("/admin/users?notice=disabled-link");
  expect(await env.DB.prepare("SELECT count(*) AS n FROM setup_links WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
});
it("enabling a user clears links and sessions left from the disabled period", async () => {
  const { b } = await admin(); const u = await seedUser();
  await b.postForm(`/admin/users/${u.id}/disable`, {});
  const { token } = await createSetupLink(env.DB, u.id, "cli");   // e.g. the break-glass script, before it refused
  await createSession(env.DB, u.id, "ua");                       // verify's createSession racing the disable
  await b.postForm(`/admin/users/${u.id}/enable`, {});
  expect((await getUser(env.DB, u.id))?.disabled).toBe(false);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM setup_links WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
  expect(await env.DB.prepare("SELECT count(*) AS n FROM sessions WHERE user_id = ?").bind(u.id).first("n")).toBe(0);
  expect((await new TestBrowser().get(`/setup/${token}`)).status).toBe(410);
});
it("enabling an already enabled user keeps their sessions", async () => {
  const { b } = await admin(); const u = await seedUser(); const b2 = new TestBrowser(); await signIn(b2, u);
  await b.postForm(`/admin/users/${u.id}/enable`, {});
  expect((await b2.get("/")).headers.get("location")).toBe("/account");
});
it("enable cleans up before it flips the flag: a failing cleanup leaves the user disabled", async () => {
  const { b } = await admin(); const u = await seedUser();
  await b.postForm(`/admin/users/${u.id}/disable`, {});
  await createSession(env.DB, u.id, "ua");
  await env.DB.prepare("CREATE TRIGGER fail_sess BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'delete failed'); END").run();
  try {
    expect((await b.postForm(`/admin/users/${u.id}/enable`, {})).status).toBe(500);
  } finally {
    await env.DB.prepare("DROP TRIGGER fail_sess").run();
  }
  expect((await getUser(env.DB, u.id))?.disabled).toBe(true);
});
it("new setup link for an existing user is shown once", async () => {
  const { b } = await admin(); const u = await seedUser();
  const body = await (await b.postForm(`/admin/users/${u.id}/setup-link`, {})).text();
  expect(body).toMatch(/https:\/\/auth\.example\.test\/setup\/[A-Za-z0-9_-]{43}/);
});
it("admin revokes a session", async () => {
  const { b: a } = await admin();
  const u = await seedUser(); const ub = new TestBrowser(); const sid = await signIn(ub, u);
  expect(await (await a.get("/admin/sessions")).text()).toContain("this session");
  expect((await a.postForm(`/admin/sessions/${sid}/revoke`, {})).status).toBe(303);
  expect((await ub.get("/account")).headers.get("location")).toMatch(/^\/signin/);
});
it("setup links list and delete", async () => {
  const { b } = await admin(); const u = await seedUser({ email: "l@x.test" });
  const { link } = await createSetupLink(env.DB, u.id, "cli");
  const page = await (await b.get("/admin/setup-links")).text();
  expect(page).toContain("l@x.test"); expect(page).toContain("open");
  await b.postForm(`/admin/setup-links/${link.id}/delete`, {});
  expect(await env.DB.prepare("SELECT count(*) AS n FROM setup_links").first("n")).toBe(0);
});
it("group membership add/remove and in-use delete refusal", async () => {
  const { b } = await admin(); const u = await seedUser();
  expect((await b.postForm("/admin/groups", { name: "family", description: "home" })).headers.get("location")).toBe("/admin/groups?notice=created");
  expect((await b.postForm("/admin/groups", { name: "family" })).headers.get("location")).toBe("/admin/groups?notice=duplicate-group");
  expect((await b.postForm("/admin/groups", { name: "Bad Name" })).headers.get("location")).toBe("/admin/groups?notice=invalid-group");
  const fam = (await getGroupByName(env.DB, "family"))!;
  expect((await b.get(`/admin/groups/${fam.id}`)).status).toBe(200);
  await b.postForm(`/admin/groups/${fam.id}/members`, { user_id: u.id });
  expect(await isMember(env.DB, u.id, fam.id)).toBe(true);
  await b.postForm(`/admin/groups/${fam.id}/members/${u.id}/delete`, {});
  expect(await isMember(env.DB, u.id, fam.id)).toBe(false);
  const ss = await createGroup(env.DB, { name: "ss" });
  await env.DB.prepare("INSERT INTO clients (id,name,secret_hash,redirect_uris,allowed_group_id,created_at) VALUES ('ss','ss','h','[]',?,0)").bind(ss.id).run();
  expect((await b.postForm(`/admin/groups/${ss.id}/delete`, {})).headers.get("location")).toContain("notice=group-in-use");
  expect((await b.postForm(`/admin/groups/${fam.id}/delete`, {})).headers.get("location")).toBe("/admin/groups?notice=deleted");
  expect((await listGroups(env.DB)).map((g) => g.name)).toEqual(["ss"]);
});
it("admin POST without CSRF → 403", async () => {
  const { b } = await admin();
  expect((await b.postForm("/admin/groups", { name: "x" }, { csrf: false })).status).toBe(403);
  expect(await getGroupByName(env.DB, "x")).toBeNull();
});
it("user actions sit in one form per row, one button per action", async () => {
  const { b } = await admin(); const u = await seedUser();
  const body = await (await b.get("/admin/users")).text();
  for (const a of ["disable", "admin", "setup-link"]) expect(body).toContain(`formaction="/admin/users/${u.id}/${a}"`);
});
it("UI: listing pages are wide, detail and edit pages keep the normal width", async () => {
  const { b } = await admin(); const u = await seedUser();
  for (const p of ["/admin/clients", "/admin/api-keys"]) expect(await (await b.get(p)).text()).toContain('<div class="auth-wide">');
  expect(await (await b.get(`/admin/users/${u.id}`)).text()).not.toContain("auth-wide");
});
