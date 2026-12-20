import { CHALLENGE_TTL_S, COOKIES } from "../config";
import { serializeCookie } from "../lib/cookies";
import { newId } from "../lib/ids";
import { nowS } from "../lib/time";

export type ChallengePurpose = "setup" | "add" | "signin" | "reverify";

export async function createChallenge(
  db: D1Database,
  input: { challenge: string; purpose: ChallengePurpose; userId?: string; setupLinkId?: string },
): Promise<string> {
  const id = newId("chl");
  await db
    .prepare("INSERT INTO webauthn_challenges (id, challenge, purpose, user_id, setup_link_id, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, input.challenge, input.purpose, input.userId ?? null, input.setupLinkId ?? null, nowS() + CHALLENGE_TTL_S)
    .run();
  return id;
}

/** Single use: the row is deleted whether or not the ceremony then succeeds. */
export async function takeChallenge(
  db: D1Database,
  id: string,
  purpose: ChallengePurpose,
  now: number,
): Promise<{ challenge: string; userId: string | null; setupLinkId: string | null } | null> {
  const r = await db
    .prepare("DELETE FROM webauthn_challenges WHERE id = ? AND purpose = ? AND expires_at > ? RETURNING challenge, user_id, setup_link_id")
    .bind(id, purpose, now)
    .first<{ challenge: string; user_id: string | null; setup_link_id: string | null }>();
  return r ? { challenge: r.challenge, userId: r.user_id, setupLinkId: r.setup_link_id } : null;
}

export function challengeCookie(id: string): string {
  return serializeCookie(COOKIES.challenge, id, CHALLENGE_TTL_S);
}
