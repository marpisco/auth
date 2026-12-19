import { newId } from "../lib/ids";
import { nowS } from "../lib/time";

export interface Passkey {
  id: string;
  userId: string;
  credentialId: string;
  publicKey: Uint8Array<ArrayBuffer>;
  counter: number;
  transports: string[];
  name: string;
  backedUp: boolean;
  createdAt: number;
  lastUsedAt: number | null;
}

interface PasskeyRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key: ArrayBuffer | number[];
  counter: number;
  transports: string;
  name: string;
  backed_up: number;
  created_at: number;
  last_used_at: number | null;
}

function toPasskey(r: PasskeyRow): Passkey {
  return {
    id: r.id,
    userId: r.user_id,
    credentialId: r.credential_id,
    publicKey: new Uint8Array(r.public_key),
    counter: r.counter,
    transports: JSON.parse(r.transports) as string[],
    name: r.name,
    backedUp: r.backed_up === 1,
    createdAt: r.created_at,
    lastUsedAt: r.last_used_at,
  };
}

/**
 * The INSERT for a new passkey. With `afterChange`, it only inserts when the statement just before it in the same
 * batch changed a row (SQLite changes()), so a batch can tie it to spending a setup link.
 */
export function insertPasskeyStatement(
  db: D1Database,
  p: Omit<Passkey, "id" | "createdAt" | "lastUsedAt">,
  opts: { afterChange?: boolean } = {},
): { statement: D1PreparedStatement; passkey: Passkey } {
  const passkey: Passkey = { ...p, id: newId("pk"), createdAt: nowS(), lastUsedAt: null };
  const guard = opts.afterChange ? " WHERE changes() = 1" : "";
  const statement = db
    .prepare(
      `INSERT INTO passkeys (id, user_id, credential_id, public_key, counter, transports, name, backed_up, created_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?${guard}`,
    )
    .bind(
      passkey.id,
      passkey.userId,
      passkey.credentialId,
      passkey.publicKey,
      passkey.counter,
      JSON.stringify(passkey.transports),
      passkey.name,
      passkey.backedUp ? 1 : 0,
      passkey.createdAt,
    );
  return { statement, passkey };
}

export async function insertPasskey(db: D1Database, p: Omit<Passkey, "id" | "createdAt" | "lastUsedAt">): Promise<Passkey> {
  const { statement, passkey } = insertPasskeyStatement(db, p);
  await statement.run();
  return passkey;
}

export async function getPasskeyByCredentialId(db: D1Database, credentialId: string): Promise<Passkey | null> {
  const r = await db.prepare("SELECT * FROM passkeys WHERE credential_id = ?").bind(credentialId).first<PasskeyRow>();
  return r ? toPasskey(r) : null;
}

export async function listPasskeys(db: D1Database, userId: string): Promise<Passkey[]> {
  const { results } = await db.prepare("SELECT * FROM passkeys WHERE user_id = ? ORDER BY created_at, id").bind(userId).all<PasskeyRow>();
  return results.map(toPasskey);
}

export async function recordPasskeyUse(db: D1Database, id: string, counter: number, now: number): Promise<void> {
  await db.prepare("UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ?").bind(counter, now, id).run();
}

export async function deletePasskey(db: D1Database, userId: string, id: string): Promise<"deleted" | "last" | "not_found"> {
  const res = await db
    .prepare("DELETE FROM passkeys WHERE id = ? AND user_id = ? AND (SELECT count(*) FROM passkeys WHERE user_id = ?) > 1")
    .bind(id, userId, userId)
    .run();
  if (res.meta.changes === 1) return "deleted";
  const exists = await db.prepare("SELECT 1 AS x FROM passkeys WHERE id = ? AND user_id = ?").bind(id, userId).first();
  return exists ? "last" : "not_found";
}
