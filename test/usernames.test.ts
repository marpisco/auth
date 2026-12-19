import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import migration from "../migrations/0002_usernames.sql?raw";
import {
  createUser, DuplicateUsernameError, getUser, getUserByLogin, InvalidUsernameError, updateUser, usernameFromEmail,
} from "../src/db/users";
import { TestBrowser } from "./helpers/browser";
import { seedUser, signIn } from "./helpers/seed";

it("usernameFromEmail takes the local part and keeps only a-z 0-9 . _ -", () => {
  expect(usernameFromEmail(" Marco.Pisco@Example.COM")).toBe("marco.pisco");
  expect(usernameFromEmail("a+b!c@x.test")).toBe("a-b-c");
  expect(usernameFromEmail(`${"x".repeat(40)}@x.test`)).toBe("x".repeat(32));
});
it("createUser derives a unique username, suffixing -2, -3", async () => {
  const a = await createUser(env.DB, { email: "marco@a.test", name: "A" });
  const b = await createUser(env.DB, { email: "Marco@b.test", name: "B" });
  const c = await createUser(env.DB, { email: "marco@c.test", name: "C" });
  expect([a.username, b.username, c.username]).toEqual(["marco", "marco-2", "marco-3"]);
});
it("explicit usernames are validated and unique", async () => {
  await createUser(env.DB, { email: "a@x.test", name: "A", username: "Marco" }).then((u) => expect(u.username).toBe("marco"));
  await expect(createUser(env.DB, { email: "b@x.test", name: "B", username: "marco" })).rejects.toBeInstanceOf(DuplicateUsernameError);
  await expect(createUser(env.DB, { email: "c@x.test", name: "C", username: "bad name" })).rejects.toBeInstanceOf(InvalidUsernameError);
  await expect(createUser(env.DB, { email: "d@x.test", name: "D", username: "x".repeat(33) })).rejects.toBeInstanceOf(InvalidUsernameError);
});
it("the database refuses a missing or invalid username", async () => {
  await expect(env.DB.prepare("INSERT INTO users (id, email, name, created_at) VALUES ('usr_x', 'n@x.test', 'N', 0)").run()).rejects.toThrow();
  await expect(env.DB.prepare("INSERT INTO users (id, email, name, username, created_at) VALUES ('usr_y', 'm@x.test', 'M', 'Bad Name', 0)").run()).rejects.toThrow();
});
it("getUserByLogin finds a user by username or by email, any case and spaces", async () => {
  const u = await createUser(env.DB, { email: "marco@x.test", name: "M", username: "mp" });
  expect((await getUserByLogin(env.DB, " MP "))?.id).toBe(u.id);
  expect((await getUserByLogin(env.DB, "Marco@X.test"))?.id).toBe(u.id);
  expect(await getUserByLogin(env.DB, "nobody")).toBeNull();
  expect(await getUserByLogin(env.DB, "")).toBeNull();
});
it("updateUser changes the username and refuses a taken one", async () => {
  const a = await createUser(env.DB, { email: "a@x.test", name: "A" }); await createUser(env.DB, { email: "b@x.test", name: "B" });
  await updateUser(env.DB, a.id, { username: "alpha", name: "Alpha" });
  expect(await getUser(env.DB, a.id)).toMatchObject({ username: "alpha", name: "Alpha" });
  await expect(updateUser(env.DB, a.id, { username: "b" })).rejects.toBeInstanceOf(DuplicateUsernameError);
});
it("migration backfill: local parts, collisions suffixed, invalid characters replaced", async () => {
  const backfill = (migration as string).split("-- backfill:start")[1].split("-- backfill:end")[0];
  await env.DB.prepare("DROP TRIGGER users_username_insert").run();
  try {
    const rows = [
      ["usr_1", "Marco@a.test", 1], ["usr_2", "marco@b.test", 2], ["usr_3", "a+b@c.test", 3],
      ["usr_4", "john+doe@d.test", 4], ["usr_5", "john-doe@e.test", 5], ["usr_6", "john-doe-2@f.test", 6], ["usr_7", "josé~x@g.test", 7],
    ] as const;
    for (const [id, email, at] of rows)
      await env.DB.prepare("INSERT INTO users (id, email, name, created_at) VALUES (?, ?, 'x', ?)").bind(id, email.toLowerCase(), at).run();
    await env.DB.prepare(backfill).run();
  } finally {
    const create = (migration as string).match(/CREATE TRIGGER users_username_insert[\s\S]*?END;/)![0];
    await env.DB.prepare(create).run();
  }
  const result = (await env.DB.prepare("SELECT id, username FROM users ORDER BY id").all<{ id: string; username: string }>()).results;
  const rows = result;
  expect(rows).toEqual([
    { id: "usr_1", username: "marco" }, { id: "usr_2", username: "marco-2" }, { id: "usr_3", username: "a-b" },
    // john+doe and john-doe both become "john-doe"; "john-doe-2" is someone else's name, so the second gets -3.
    { id: "usr_4", username: "john-doe" }, { id: "usr_5", username: "john-doe-3" }, { id: "usr_6", username: "john-doe-2" },
    { id: "usr_7", username: "jos--x" },
  ]);
  for (const r of rows) expect(r.username).toMatch(/^[a-z0-9._-]{1,32}$/);
});
it("admin sets a username at create and edits it on the user page", async () => {
  const b = new TestBrowser(); await signIn(b, await seedUser({ admin: true }));
  await b.postForm("/admin/users", { email: "new@x.test", name: "New", username: "newbie" });
  const u = (await getUserByLogin(env.DB, "newbie"))!;
  expect((await b.get(`/admin/users/${u.id}`)).status).toBe(200);
  expect((await b.postForm(`/admin/users/${u.id}`, { username: "renamed", name: "New" })).headers.get("location")).toBe(`/admin/users/${u.id}?notice=updated`);
  expect((await getUser(env.DB, u.id))?.username).toBe("renamed");
  expect((await b.postForm(`/admin/users/${u.id}`, { username: "Bad Name", name: "New" })).headers.get("location")).toBe(`/admin/users/${u.id}?notice=invalid-username`);
  await b.postForm("/admin/users", { email: "other@x.test", name: "O", username: "renamed" });
  expect(await getUserByLogin(env.DB, "other@x.test")).toBeNull();
});
