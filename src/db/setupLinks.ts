import { SETUP_LINK_TTL_S } from "../config";
import { newId } from "../lib/ids";
import { nowS } from "../lib/time";
import { hashToken, randomToken } from "../lib/tokens";

export interface SetupLink {
  id: string;
  userId: string;
  createdBy: string;
  createdAt: number;
  expiresAt: number;
  usedAt: number | null;
}

interface SetupLinkRow {
  id: string;
  user_id: string;
  created_by: string;
  created_at: number;
  expires_at: number;
  used_at: number | null;
}

function toSetupLink(r: SetupLinkRow): SetupLink {
  return { id: r.id, userId: r.user_id, createdBy: r.created_by, createdAt: r.created_at, expiresAt: r.expires_at, usedAt: r.used_at };
}

export async function createSetupLink(db: D1Database, userId: string, createdBy: string): Promise<{ token: string; link: SetupLink }> {
  const token = randomToken();
  const now = nowS();
  const link: SetupLink = { id: newId("sul"), userId, createdBy, createdAt: now, expiresAt: now + SETUP_LINK_TTL_S, usedAt: null };
  await db
    .prepare("INSERT INTO setup_links (id, user_id, token_hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(link.id, userId, await hashToken(token), createdBy, link.createdAt, link.expiresAt)
    .run();
  return { token, link };
}

/** Open, unexpired link whose user exists and is enabled. */
export async function findUsableSetupLink(db: D1Database, token: string, now: number): Promise<SetupLink | null> {
  const r = await db
    .prepare(
      `SELECT l.* FROM setup_links l JOIN users u ON u.id = l.user_id
       WHERE l.token_hash = ? AND l.used_at IS NULL AND l.expires_at > ? AND u.disabled = 0`,
    )
    .bind(await hashToken(token), now)
    .first<SetupLinkRow>();
  return r ? toSetupLink(r) : null;
}

/** Spends an open, unexpired link, only while its user is still enabled (the user may be disabled after /options). */
export function consumeSetupLinkStatement(db: D1Database, id: string, now: number): D1PreparedStatement {
  return db
    .prepare(
      `UPDATE setup_links SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?
       AND user_id IN (SELECT id FROM users WHERE disabled = 0)`,
    )
    .bind(now, id, now);
}

export async function consumeSetupLink(db: D1Database, id: string, now: number): Promise<boolean> {
  const res = await consumeSetupLinkStatement(db, id, now).run();
  return res.meta.changes === 1;
}

export async function listSetupLinks(db: D1Database): Promise<(SetupLink & { email: string })[]> {
  const { results } = await db
    .prepare("SELECT l.*, u.email FROM setup_links l JOIN users u ON u.id = l.user_id ORDER BY l.created_at DESC")
    .all<SetupLinkRow & { email: string }>();
  return results.map((r) => ({ ...toSetupLink(r), email: r.email }));
}

export function deleteSetupLinkStatement(db: D1Database, id: string): D1PreparedStatement {
  return db.prepare("DELETE FROM setup_links WHERE id = ?").bind(id);
}

export async function deleteSetupLink(db: D1Database, id: string): Promise<void> {
  await deleteSetupLinkStatement(db, id).run();
}

/** Deletes the user's open links. Used links stay as history. Called on disable and on enable (`setUserDisabled`). */
export async function deleteOpenSetupLinksForUser(db: D1Database, userId: string): Promise<void> {
  await db.prepare("DELETE FROM setup_links WHERE user_id = ? AND used_at IS NULL").bind(userId).run();
}

export async function setupLinkExists(db: D1Database, id: string): Promise<boolean> {
  return (await db.prepare("SELECT 1 AS x FROM setup_links WHERE id = ?").bind(id).first()) !== null;
}

export function setupUrl(issuer: string, token: string): string {
  return `${issuer}/setup/${token}`;
}
