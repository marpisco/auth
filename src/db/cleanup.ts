const DAY_S = 86_400;

/** Daily cron: drop rows that can never be used again. */
export async function cleanup(db: D1Database, now: number): Promise<void> {
  await db.batch([
    db.prepare("DELETE FROM webauthn_challenges WHERE expires_at <= ?").bind(now),
    db.prepare("DELETE FROM auth_codes WHERE expires_at < ?1 OR (used_at IS NOT NULL AND used_at < ?1)").bind(now - DAY_S),
    db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now),
    // Spent refresh tokens stay until they expire, so reusing one still revokes its family.
    db.prepare("DELETE FROM refresh_tokens WHERE expires_at < ?1 OR revoked_at < ?1").bind(now - DAY_S),
    db.prepare("DELETE FROM setup_links WHERE expires_at < ?1 OR (used_at IS NOT NULL AND used_at < ?1)").bind(now - 30 * DAY_S),
  ]);
}
