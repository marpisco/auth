import { CODE_TTL_S } from "../config";
import { nowS } from "../lib/time";
import { hashToken, randomToken } from "../lib/tokens";

export interface AuthCodeRow {
  code_hash: string;
  client_id: string;
  user_id: string;
  redirect_uri: string;
  scope: string;
  /** "" when the client sent no nonce (column is NOT NULL); the ID token then has no nonce claim. */
  nonce: string;
  code_challenge: string;
  /** When the session behind the code signed in; NULL for codes issued before migration 0008. */
  auth_time: number | null;
  /** The session the code was issued in; null for codes from before migration 0009. */
  session_id: string | null;
  created_at: number;
  expires_at: number;
  used_at: number | null;
}

export async function createAuthCode(
  db: D1Database,
  input: { clientId: string; userId: string; redirectUri: string; scope: string; nonce: string; codeChallenge: string; authTime: number; sessionId: string },
): Promise<string> {
  const code = randomToken();
  const now = nowS();
  await db
    .prepare(
      "INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, session_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(await hashToken(code), input.clientId, input.userId, input.redirectUri, input.scope, input.nonce, input.codeChallenge, input.authTime, input.sessionId, now, now + CODE_TTL_S)
    .run();
  return code;
}

/**
 * Single use: marks the code used and returns it, or null when unknown, used, expired or issued to another client
 * (so another client can't burn it).
 */
export async function consumeAuthCode(db: D1Database, code: string, clientId: string, now: number): Promise<AuthCodeRow | null> {
  return db
    .prepare("UPDATE auth_codes SET used_at = ? WHERE code_hash = ? AND client_id = ? AND used_at IS NULL AND expires_at > ? RETURNING *")
    .bind(now, await hashToken(code), clientId, now)
    .first<AuthCodeRow>();
}
