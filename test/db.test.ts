import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createUser, DuplicateEmailError, getUser, getUserByEmail, groupNamesForUser, listUsers, setUserFlags } from "../src/db/users";
import {
  addMember, createGroup, deleteGroup, DuplicateGroupError, GroupInUseError,
  InvalidGroupNameError, isMember, listGroups, listMembers, removeMember,
} from "../src/db/groups";

it("createUser normalizes email and rejects case-variant duplicates", async () => {
  const u = await createUser(env.DB, { email: "  Marco@Example.COM ", name: "Marco" });
  expect(u.email).toBe("marco@example.com");
  expect(u.id).toMatch(/^usr_[0-9A-HJKMNP-TV-Z]{26}$/);
  await expect(createUser(env.DB, { email: "marco@example.com", name: "x" })).rejects.toBeInstanceOf(DuplicateEmailError);
  expect((await getUserByEmail(env.DB, "MARCO@example.com"))?.id).toBe(u.id);
});
it("setUserFlags and listUsers", async () => {
  const u = await createUser(env.DB, { email: "f@x.test", name: "F", isAdmin: true });
  await setUserFlags(env.DB, u.id, { disabled: true });
  expect(await getUser(env.DB, u.id)).toMatchObject({ isAdmin: true, disabled: true });
  await setUserFlags(env.DB, u.id, { isAdmin: false });
  expect(await getUser(env.DB, u.id)).toMatchObject({ isAdmin: false, disabled: true });
  expect((await listUsers(env.DB)).map((x) => x.id)).toEqual([u.id]);
});
it("groups: invalid names refused, membership idempotent, names sorted", async () => {
  await expect(createGroup(env.DB, { name: "Bad Name" })).rejects.toBeInstanceOf(InvalidGroupNameError);
  const u = await createUser(env.DB, { email: "a@x.test", name: "A" });
  const ss = await createGroup(env.DB, { name: "ss" }), adm = await createGroup(env.DB, { name: "admins" });
  await expect(createGroup(env.DB, { name: "ss" })).rejects.toBeInstanceOf(DuplicateGroupError);
  await addMember(env.DB, ss.id, u.id); await addMember(env.DB, ss.id, u.id); await addMember(env.DB, adm.id, u.id);
  expect(await groupNamesForUser(env.DB, u.id)).toEqual(["admins", "ss"]);
  expect(await isMember(env.DB, u.id, ss.id)).toBe(true);
  expect((await listMembers(env.DB, ss.id)).map((x) => x.id)).toEqual([u.id]);
  expect((await listGroups(env.DB)).find((g) => g.id === ss.id)?.memberCount).toBe(1);
  await removeMember(env.DB, ss.id, u.id);
  expect(await isMember(env.DB, u.id, ss.id)).toBe(false);
});
it("deleteGroup refuses a group used by a client", async () => {
  const g = await createGroup(env.DB, { name: "ss" });
  await env.DB.prepare("INSERT INTO clients (id,name,secret_hash,redirect_uris,allowed_group_id,created_at) VALUES ('ss','ss','h','[]',?,0)").bind(g.id).run();
  await expect(deleteGroup(env.DB, g.id)).rejects.toBeInstanceOf(GroupInUseError);
  const free = await createGroup(env.DB, { name: "family" });
  await deleteGroup(env.DB, free.id);
  expect((await listGroups(env.DB)).map((x) => x.name)).toEqual(["ss"]);
});
