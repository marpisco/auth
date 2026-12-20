import { COOKIES, SESSION_TTL_S } from "../config";
import { serializeCookie } from "../lib/cookies";
import { newId } from "../lib/ids";
import { nowS } from "../lib/time";
import { hashToken, randomToken } from "../lib/tokens";
import { endGrantsForUserStatements } from "./refreshTokens";
import { toUser, USER_COLUMNS, type User } from "./users";

export interface Session {
  id: string;
  userId: string;
  user: User;
  createdAt: number;
  /** When this session last proved the user: sign-in, setup link, or a passkey re-check on /account. */
  verifiedAt: number;
  expiresAt: number;
}

const BUMP_EVERY_S = 3600;

export async function createSession(db: D1Database, userId: string, userAgent: string): Promise<{ token: string; session: Session }> {
  const token = randomToken();
  const now = nowS();
  const id = newId("ses");
  await db
    .prepare(
      "INSERT INTO sessions (id, token_hash, user_id, user_agent, created_at, verified_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id, await hashToken(token), userId, userAgent.slice(0, 200), now, now, now + SESSION_TTL_S, now)
    .run();
  const row = await db.prepare(`SELECT ${USER_COLUMNS} FROM users WHERE id = ?`).bind(userId).first<Parameters<typeof toUser>[0]>();
  if (!row) throw new Error("session for a missing user");
  return { token, session: { id, userId, user: toUser(row), createdAt: now, verifiedAt: now, expiresAt: now + SESSION_TTL_S } };
}

type SessionRow = Parameters<typeof toUser>[0] & {
  session_id: string;
  session_created_at: number;
  verified_at: number;
  expires_at: number;
  last_seen_at: number;
};

export async function getSessionByToken(db: D1Database, token: string, now: number): Promise<Session | null> {
  const row = await db
    .prepare(
      `SELECT ${USER_COLUMNS}, s.id AS session_id, s.created_at AS session_created_at, s.verified_at, s.expires_at, s.last_seen_at
       FROM sessions s JOIN users ON users.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND users.disabled = 0`,
    )
    .bind(await hashToken(token), now)
    .first<SessionRow>();
  if (!row) return null;
  if (now - row.last_seen_at >= BUMP_EVERY_S) {
    await db.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ?").bind(now, row.session_id).run();
  }
  const user = toUser(row);
  return { id: row.session_id, userId: user.id, user, createdAt: row.session_created_at, verifiedAt: row.verified_at, expiresAt: row.expires_at };
}

export async function listSessions(db: D1Database): Promise<(Session & { userAgent: string; lastSeenAt: number })[]> {
  const { results } = await db
    .prepare(
      `SELECT ${USER_COLUMNS}, s.id AS session_id, s.created_at AS session_created_at, s.verified_at, s.expires_at, s.last_seen_at, s.user_agent
       FROM sessions s JOIN users ON users.id = s.user_id
       WHERE s.expires_at > ? ORDER BY s.last_seen_at DESC`,
    )
    .bind(nowS())
    .all<SessionRow & { user_agent: string }>();
  return results.map((r) => {
    const user = toUser(r);
    return {
      id: r.session_id,
      userId: user.id,
      user,
      createdAt: r.session_created_at,
      verifiedAt: r.verified_at,
      expiresAt: r.expires_at,
      userAgent: r.user_agent,
      lastSeenAt: r.last_seen_at,
    };
  });
}

/** Records a passkey re-check on this session (see `verifiedAt`). */
export async function markSessionVerified(db: D1Database, id: string, now: number): Promise<void> {
  await db.prepare("UPDATE sessions SET verified_at = ? WHERE id = ?").bind(now, id).run();
}

export function deleteSessionStatement(db: D1Database, id: string): D1PreparedStatement {
  return db.prepare("DELETE FROM sessions WHERE id = ?").bind(id);
}

export async function deleteSession(db: D1Database, id: string): Promise<void> {
  await deleteSessionStatement(db, id).run();
}

export async function sessionExists(db: D1Database, id: string): Promise<boolean> {
  return (await db.prepare("SELECT 1 AS x FROM sessions WHERE id = ?").bind(id).first()) !== null;
}

/** Ends every session of the user, and their grants (refresh tokens and pending codes start from a session). */
export async function deleteSessionsForUser(db: D1Database, userId: string): Promise<void> {
  await db.batch([db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId), ...endGrantsForUserStatements(db, userId, nowS())]);
}

/** Ends every session of the user except `keepId` (e.g. after a passkey is removed), and every grant. */
export async function deleteOtherSessions(db: D1Database, userId: string, keepId: string): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?").bind(userId, keepId),
    ...endGrantsForUserStatements(db, userId, nowS()),
  ]);
}

export function sessionCookie(token: string): string {
  return serializeCookie(COOKIES.session, token, SESSION_TTL_S);
}
