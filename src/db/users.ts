import { newId } from "../lib/ids";
import { nowS } from "../lib/time";
import { isUniqueViolation } from "./errors";

export interface User {
  id: string;
  email: string;
  username: string;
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
export class DuplicateUsernameError extends Error {
  constructor() {
    super("duplicate username");
  }
}
export class InvalidUsernameError extends Error {
  constructor() {
    super("invalid username");
  }
}

export const USERNAME = /^[a-z0-9._-]{1,32}$/;

/** Default username: the email's local part, lowercased, other characters replaced by "-", at most 32 characters. */
export function usernameFromEmail(email: string): string {
  const local = normalizeEmail(email).split("@")[0] ?? "";
  return local.replace(/[^a-z0-9._-]/g, "-").slice(0, 32) || "user";
}

function normalizeUsername(username: string): string {
  const u = username.trim().toLowerCase();
  if (!USERNAME.test(u)) throw new InvalidUsernameError();
  return u;
}

async function usernameTaken(db: D1Database, username: string): Promise<boolean> {
  return (await db.prepare("SELECT 1 AS x FROM users WHERE username = ?").bind(username).first()) !== null;
}

/** usernameFromEmail, suffixed -2, -3… until free. */
async function freeUsername(db: D1Database, email: string): Promise<string> {
  const base = usernameFromEmail(email);
  if (!(await usernameTaken(db, base))) return base;
  for (let n = 2; ; n++) {
    const candidate = `${base.slice(0, 32 - String(n).length - 1)}-${n}`;
    if (!(await usernameTaken(db, candidate))) return candidate;
  }
}

function mapUniqueError(err: unknown): never {
  if (isUniqueViolation(err)) {
    if (err instanceof Error && err.message.includes("users.username")) throw new DuplicateUsernameError();
    throw new DuplicateEmailError();
  }
  throw err;
}

interface UserRow {
  id: string;
  email: string;
  username: string;
  name: string;
  is_admin: number;
  disabled: number;
  created_at: number;
}

export function toUser(r: UserRow): User {
  return {
    id: r.id,
    email: r.email,
    username: r.username,
    name: r.name,
    isAdmin: r.is_admin === 1,
    disabled: r.disabled === 1,
    createdAt: r.created_at,
  };
}

export const USER_COLUMNS = "users.id, users.email, users.username, users.name, users.is_admin, users.disabled, users.created_at";

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function createUser(
  db: D1Database,
  input: { email: string; name: string; isAdmin?: boolean; username?: string },
): Promise<User> {
  const user: User = {
    id: newId("usr"),
    email: normalizeEmail(input.email),
    username: input.username?.trim() ? normalizeUsername(input.username) : await freeUsername(db, input.email),
    name: input.name.trim(),
    isAdmin: input.isAdmin ?? false,
    disabled: false,
    createdAt: nowS(),
  };
  try {
    await db
      .prepare("INSERT INTO users (id, email, username, name, is_admin, disabled, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)")
      .bind(user.id, user.email, user.username, user.name, user.isAdmin ? 1 : 0, user.createdAt)
      .run();
  } catch (err) {
    mapUniqueError(err);
  }
  return user;
}

/** Sign-in name: an email (has "@") or a username, any case, spaces trimmed. */
export async function getUserByLogin(db: D1Database, login: string): Promise<User | null> {
  const value = login.trim().toLowerCase();
  if (!value) return null;
  const column = value.includes("@") ? "email" : "username";
  const r = await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE ${column} = ?`).bind(value).first<UserRow>();
  return r ? toUser(r) : null;
}

export async function updateUser(db: D1Database, id: string, input: { username?: string; name?: string }): Promise<void> {
  try {
    if (input.username !== undefined) {
      await db.prepare("UPDATE users SET username = ? WHERE id = ?").bind(normalizeUsername(input.username), id).run();
    }
    if (input.name !== undefined) {
      const name = input.name.trim();
      if (!name || name.length > 100) throw new Error("invalid name");
      await db.prepare("UPDATE users SET name = ? WHERE id = ?").bind(name, id).run();
    }
  } catch (err) {
    mapUniqueError(err);
  }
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
