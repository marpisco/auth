import { REFRESH_REUSE_GRACE_S, REFRESH_TTL_S } from "../config";
import { hashToken, randomToken } from "../lib/tokens";

export interface RefreshRow {
  token_hash: string;
  family_id: string;
  client_id: string;
  user_id: string;
  scope: string;
  created_at: number;
  expires_at: number;
  used_at: number | null;
  revoked_at: number | null;
}

/**
 * A new refresh token (stored as its SHA-256), in a new family unless one is given. A new family lives REFRESH_TTL_S;
 * a rotation passes the spent token's `expiresAt`, so a family never outlives its first sign-in by more than that.
 */
export async function issueRefreshToken(
  db: D1Database,
  input: { clientId: string; userId: string; scope: string; familyId?: string; expiresAt?: number; now: number },
): Promise<string> {
  const token = randomToken();
  await db
    .prepare(
      "INSERT INTO refresh_tokens (token_hash, family_id, client_id, user_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(await hashToken(token), input.familyId ?? randomToken(16), input.clientId, input.userId, input.scope, input.now, input.expiresAt ?? input.now + REFRESH_TTL_S)
    .run();
  return token;
}

export async function revokeRefreshFamily(db: D1Database, familyId: string, now: number): Promise<void> {
  await db.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL").bind(now, familyId).run();
}

/** Revokes every refresh token of the user, for the places that end the user's sessions for security reasons. */
export function revokeRefreshTokensForUserStatement(db: D1Database, userId: string, now: number): D1PreparedStatement {
  return db.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, userId);
}

export async function revokeRefreshTokensForUser(db: D1Database, userId: string, now: number): Promise<void> {
  await revokeRefreshTokensForUserStatement(db, userId, now).run();
}

/** The same for the user of a session, batched before the session row is deleted (an admin ending one session). */
export function revokeRefreshTokensForSessionUserStatement(db: D1Database, sessionId: string, now: number): D1PreparedStatement {
  return db
    .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = (SELECT user_id FROM sessions WHERE id = ?) AND revoked_at IS NULL")
    .bind(now, sessionId);
}

/**
 * Spends a refresh token for this client (single use). A token that was already spent is a sign of theft: its whole
 * family is revoked, unless it was spent less than REFRESH_REUSE_GRACE_S ago (two parallel refreshes, or a retry after
 * a lost response), which is refused without revoking, so the token the first request got keeps working. Returns the
 * spent row, or null.
 */
export async function useRefreshToken(db: D1Database, token: string, clientId: string, now: number): Promise<RefreshRow | null> {
  const hash = await hashToken(token);
  const row = await db
    .prepare(
      "UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ? AND client_id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ? RETURNING *",
    )
    .bind(now, hash, clientId, now)
    .first<RefreshRow>();
  if (row) return row;
  const spent = await db.prepare("SELECT family_id, used_at FROM refresh_tokens WHERE token_hash = ?").bind(hash).first<RefreshRow>();
  if (spent?.used_at !== null && spent?.used_at !== undefined && now - spent.used_at >= REFRESH_REUSE_GRACE_S) {
    await revokeRefreshFamily(db, spent.family_id, now);
  }
  return null;
}
