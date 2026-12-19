import { newId } from "../lib/ids";
import { nowS } from "../lib/time";
import { hashToken, randomToken } from "../lib/tokens";

export interface ApiKey {
  id: string;
  ownerId: string;
  label: string;
  keyPrefix: string;
  createdAt: number;
  lastUsedAt: number | null;
  revokedAt: number | null;
}

interface ApiKeyRow {
  id: string;
  owner_id: string;
  label: string;
  key_prefix: string;
  created_at: number;
  last_used_at: number | null;
  revoked_at: number | null;
}

function toApiKey(r: ApiKeyRow): ApiKey {
  return {
    id: r.id,
    ownerId: r.owner_id,
    label: r.label,
    keyPrefix: r.key_prefix,
    createdAt: r.created_at,
    lastUsedAt: r.last_used_at,
    revokedAt: r.revoked_at,
  };
}

export const API_KEY_PREFIX = "ak_";

/** A new key "ak_" + 43 random characters and its INSERT. Only its SHA-256 is stored; the key is returned once. */
export async function prepareApiKey(
  db: D1Database,
  input: { ownerId: string; label: string },
): Promise<{ key: string; apiKey: ApiKey; statement: D1PreparedStatement }> {
  const random = randomToken();
  const key = `${API_KEY_PREFIX}${random}`;
  const apiKey: ApiKey = {
    id: newId("key"),
    ownerId: input.ownerId,
    label: input.label.trim().slice(0, 100) || "key",
    keyPrefix: random.slice(0, 8),
    createdAt: nowS(),
    lastUsedAt: null,
    revokedAt: null,
  };
  const statement = db
    .prepare("INSERT INTO api_keys (id, owner_id, label, key_prefix, key_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(apiKey.id, apiKey.ownerId, apiKey.label, apiKey.keyPrefix, await hashToken(key), apiKey.createdAt);
  return { key, apiKey, statement };
}

export async function createApiKey(db: D1Database, input: { ownerId: string; label: string }): Promise<{ key: string; apiKey: ApiKey }> {
  const { key, apiKey, statement } = await prepareApiKey(db, input);
  await statement.run();
  return { key, apiKey };
}

/** The live (not revoked) key with this value. Doesn't record the use: see touchApiKey. */
export async function findApiKey(db: D1Database, key: string): Promise<ApiKey | null> {
  if (!key.startsWith(API_KEY_PREFIX)) return null;
  const r = await db.prepare("SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL").bind(await hashToken(key)).first<ApiKeyRow>();
  return r ? toApiKey(r) : null;
}

const TOUCH_EVERY_S = 3600;

/** Records a use of an accepted key, at most once an hour. */
export async function touchApiKey(db: D1Database, apiKey: ApiKey, now: number): Promise<void> {
  if (apiKey.lastUsedAt !== null && now - apiKey.lastUsedAt < TOUCH_EVERY_S) return;
  await db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").bind(now, apiKey.id).run();
}

export async function listApiKeys(db: D1Database): Promise<(ApiKey & { ownerEmail: string })[]> {
  const { results } = await db
    .prepare("SELECT k.*, u.email AS owner_email FROM api_keys k JOIN users u ON u.id = k.owner_id ORDER BY k.created_at DESC")
    .all<ApiKeyRow & { owner_email: string }>();
  return results.map((r) => ({ ...toApiKey(r), ownerEmail: r.owner_email }));
}

export function revokeApiKeyStatement(db: D1Database, id: string): D1PreparedStatement {
  return db.prepare("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(nowS(), id);
}

export async function revokeApiKey(db: D1Database, id: string): Promise<void> {
  await revokeApiKeyStatement(db, id).run();
}

export async function apiKeyExists(db: D1Database, id: string): Promise<boolean> {
  return (await db.prepare("SELECT 1 AS x FROM api_keys WHERE id = ?").bind(id).first()) !== null;
}
