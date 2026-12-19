import { newId } from "../lib/ids";
import { nowS } from "../lib/time";
import { isUniqueViolation } from "./errors";

export interface User {
  id: string;
  email: string;
  name: string;
  isAdmin: boolean;
  disabled: boolean;
  createdAt: number;
}

export class DuplicateEmailError extends Error {
  constructor() {
    super("duplicate email");
  }
}

interface UserRow {
  id: string;
  email: string;
  name: string;
  is_admin: number;
  disabled: number;
  created_at: number;
}

export function toUser(r: UserRow): User {
  return { id: r.id, email: r.email, name: r.name, isAdmin: r.is_admin === 1, disabled: r.disabled === 1, createdAt: r.created_at };
}

export const USER_COLUMNS = "users.id, users.email, users.name, users.is_admin, users.disabled, users.created_at";

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function createUser(db: D1Database, input: { email: string; name: string; isAdmin?: boolean }): Promise<User> {
  const user: User = {
    id: newId("usr"),
    email: normalizeEmail(input.email),
    name: input.name.trim(),
    isAdmin: input.isAdmin ?? false,
    disabled: false,
    createdAt: nowS(),
  };
  try {
    await db
      .prepare("INSERT INTO users (id, email, name, is_admin, disabled, created_at) VALUES (?, ?, ?, ?, 0, ?)")
      .bind(user.id, user.email, user.name, user.isAdmin ? 1 : 0, user.createdAt)
      .run();
  } catch (err) {
    if (isUniqueViolation(err)) throw new DuplicateEmailError();
    throw err;
  }
  return user;
}

export async function getUser(db: D1Database, id: string): Promise<User | null> {
  const r = await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`).bind(id).first<UserRow>();
  return r ? toUser(r) : null;
}

export async function getUserByEmail(db: D1Database, email: string): Promise<User | null> {
  const r = await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE email = ?`).bind(normalizeEmail(email)).first<UserRow>();
  return r ? toUser(r) : null;
}

export async function listUsers(db: D1Database): Promise<User[]> {
  const { results } = await db.prepare(`SELECT ${USER_COLUMNS} FROM users ORDER BY email`).all<UserRow>();
  return results.map(toUser);
}

export async function setUserFlags(db: D1Database, id: string, flags: { isAdmin?: boolean; disabled?: boolean }): Promise<void> {
  if (flags.isAdmin !== undefined) {
    await db.prepare("UPDATE users SET is_admin = ? WHERE id = ?").bind(flags.isAdmin ? 1 : 0, id).run();
  }
  if (flags.disabled !== undefined) {
    await db.prepare("UPDATE users SET disabled = ? WHERE id = ?").bind(flags.disabled ? 1 : 0, id).run();
  }
}

export async function groupNamesForUser(db: D1Database, userId: string): Promise<string[]> {
  const { results } = await db
    .prepare("SELECT g.name FROM memberships m JOIN groups g ON g.id = m.group_id WHERE m.user_id = ? ORDER BY g.name")
    .bind(userId)
    .all<{ name: string }>();
  return results.map((r) => r.name);
}
