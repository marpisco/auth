import { newId } from "../lib/ids";
import { nowS } from "../lib/time";
import { isForeignKeyViolation, isUniqueViolation } from "./errors";
import { toUser, USER_COLUMNS, type User } from "./users";

export interface Group {
  id: string;
  name: string;
  description: string;
  createdAt: number;
}

export class DuplicateGroupError extends Error {
  constructor() {
    super("duplicate group");
  }
}
export class InvalidGroupNameError extends Error {
  constructor() {
    super("invalid group name");
  }
}
export class GroupInUseError extends Error {
  constructor() {
    super("group in use");
  }
}

export const GROUP_NAME = /^[a-z0-9-]{1,32}$/;

interface GroupRow {
  id: string;
  name: string;
  description: string;
  created_at: number;
}

function toGroup(r: GroupRow): Group {
  return { id: r.id, name: r.name, description: r.description, createdAt: r.created_at };
}

export async function createGroup(db: D1Database, input: { name: string; description?: string }): Promise<Group> {
  if (!GROUP_NAME.test(input.name)) throw new InvalidGroupNameError();
  const group: Group = { id: newId("grp"), name: input.name, description: (input.description ?? "").trim(), createdAt: nowS() };
  try {
    await db
      .prepare("INSERT INTO groups (id, name, description, created_at) VALUES (?, ?, ?, ?)")
      .bind(group.id, group.name, group.description, group.createdAt)
      .run();
  } catch (err) {
    if (isUniqueViolation(err)) throw new DuplicateGroupError();
    throw err;
  }
  return group;
}

export async function getGroup(db: D1Database, id: string): Promise<Group | null> {
  const r = await db.prepare("SELECT * FROM groups WHERE id = ?").bind(id).first<GroupRow>();
  return r ? toGroup(r) : null;
}

export async function getGroupByName(db: D1Database, name: string): Promise<Group | null> {
  const r = await db.prepare("SELECT * FROM groups WHERE name = ?").bind(name).first<GroupRow>();
  return r ? toGroup(r) : null;
}

export async function listGroups(db: D1Database): Promise<(Group & { memberCount: number })[]> {
  const { results } = await db
    .prepare(
      "SELECT g.*, (SELECT count(*) FROM memberships m WHERE m.group_id = g.id) AS member_count FROM groups g ORDER BY g.name",
    )
    .all<GroupRow & { member_count: number }>();
  return results.map((r) => ({ ...toGroup(r), memberCount: r.member_count }));
}

export async function deleteGroup(db: D1Database, id: string): Promise<void> {
  try {
    await db.prepare("DELETE FROM groups WHERE id = ?").bind(id).run();
  } catch (err) {
    if (isForeignKeyViolation(err)) throw new GroupInUseError();
    throw err;
  }
}

export function addMemberStatement(db: D1Database, groupId: string, userId: string): D1PreparedStatement {
  return db
    .prepare("INSERT INTO memberships (user_id, group_id, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
    .bind(userId, groupId, nowS());
}

export async function addMember(db: D1Database, groupId: string, userId: string): Promise<void> {
  await addMemberStatement(db, groupId, userId).run();
}

export function removeMemberStatement(db: D1Database, groupId: string, userId: string): D1PreparedStatement {
  return db.prepare("DELETE FROM memberships WHERE group_id = ? AND user_id = ?").bind(groupId, userId);
}

export async function removeMember(db: D1Database, groupId: string, userId: string): Promise<void> {
  await removeMemberStatement(db, groupId, userId).run();
}

export async function listMembers(db: D1Database, groupId: string): Promise<User[]> {
  const { results } = await db
    .prepare(`SELECT ${USER_COLUMNS} FROM memberships m JOIN users ON users.id = m.user_id WHERE m.group_id = ? ORDER BY users.email`)
    .bind(groupId)
    .all<Parameters<typeof toUser>[0]>();
  return results.map(toUser);
}

export async function isMember(db: D1Database, userId: string, groupId: string): Promise<boolean> {
  const r = await db.prepare("SELECT 1 AS x FROM memberships WHERE user_id = ? AND group_id = ?").bind(userId, groupId).first();
  return r !== null;
}
