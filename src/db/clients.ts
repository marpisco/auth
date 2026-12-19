import { nowS } from "../lib/time";
import { hashToken, randomToken, safeEqual } from "../lib/tokens";
import { isForeignKeyViolation, isUniqueViolation } from "./errors";

export interface Client {
  id: string;
  name: string;
  secretHash: string;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  allowedGroupId: string;
  /** An MCP client: admins only, no openid/nonce needed, its access tokens open /mcp. */
  mcp: boolean;
  createdAt: number;
}

export type ClientInput = {
  id: string;
  name: string;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  allowedGroupId: string;
  mcp?: boolean;
};

export type InvalidClientKey = "invalid-client" | "invalid-name" | "invalid-redirect" | "invalid-group" | "duplicate-client";

export class InvalidClientError extends Error {
  constructor(readonly key: InvalidClientKey) {
    super(key);
  }
}

export const CLIENT_ID = /^[a-z0-9-]{2,32}$/;

interface ClientRow {
  id: string;
  name: string;
  secret_hash: string;
  redirect_uris: string;
  post_logout_redirect_uris: string;
  allowed_group_id: string;
  mcp: number;
  created_at: number;
}

function toClient(r: ClientRow): Client {
  return {
    id: r.id,
    name: r.name,
    secretHash: r.secret_hash,
    redirectUris: JSON.parse(r.redirect_uris) as string[],
    postLogoutRedirectUris: JSON.parse(r.post_logout_redirect_uris) as string[],
    allowedGroupId: r.allowed_group_id,
    mcp: r.mcp === 1,
    createdAt: r.created_at,
  };
}

/** Absolute https URL (or http on localhost / 127.0.0.1), no fragment, no userinfo. */
export function validateRedirectUri(uri: string): boolean {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (url.hash || uri.includes("#") || url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
}

function validate(input: Omit<ClientInput, "id">): void {
  if (!input.name.trim() || input.name.length > 100) throw new InvalidClientError("invalid-name");
  if (input.redirectUris.length === 0 || !input.redirectUris.every(validateRedirectUri)) throw new InvalidClientError("invalid-redirect");
  if (!input.postLogoutRedirectUris.every(validateRedirectUri)) throw new InvalidClientError("invalid-redirect");
}

function mapDbError(err: unknown): never {
  if (isForeignKeyViolation(err)) throw new InvalidClientError("invalid-group");
  if (isUniqueViolation(err)) throw new InvalidClientError("duplicate-client");
  throw err;
}

export async function createClient(db: D1Database, input: ClientInput): Promise<{ client: Client; secret: string }> {
  if (!CLIENT_ID.test(input.id)) throw new InvalidClientError("invalid-client");
  validate(input);
  const secret = randomToken();
  const client: Client = { ...input, name: input.name.trim(), mcp: input.mcp ?? false, secretHash: await hashToken(secret), createdAt: nowS() };
  try {
    await db
      .prepare(
        "INSERT INTO clients (id, name, secret_hash, redirect_uris, post_logout_redirect_uris, allowed_group_id, mcp, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .bind(
        client.id,
        client.name,
        client.secretHash,
        JSON.stringify(client.redirectUris),
        JSON.stringify(client.postLogoutRedirectUris),
        client.allowedGroupId,
        client.mcp ? 1 : 0,
        client.createdAt,
      )
      .run();
  } catch (err) {
    mapDbError(err);
  }
  return { client, secret };
}

export async function getClient(db: D1Database, id: string): Promise<Client | null> {
  const r = await db.prepare("SELECT * FROM clients WHERE id = ?").bind(id).first<ClientRow>();
  return r ? toClient(r) : null;
}

export async function listClients(db: D1Database): Promise<(Client & { groupName: string })[]> {
  const { results } = await db
    .prepare("SELECT c.*, g.name AS group_name FROM clients c JOIN groups g ON g.id = c.allowed_group_id ORDER BY c.id")
    .all<ClientRow & { group_name: string }>();
  return results.map((r) => ({ ...toClient(r), groupName: r.group_name }));
}

export async function updateClient(db: D1Database, id: string, input: Omit<ClientInput, "id">): Promise<void> {
  validate(input);
  try {
    await db
      .prepare("UPDATE clients SET name = ?, redirect_uris = ?, post_logout_redirect_uris = ?, allowed_group_id = ?, mcp = ? WHERE id = ?")
      .bind(
        input.name.trim(),
        JSON.stringify(input.redirectUris),
        JSON.stringify(input.postLogoutRedirectUris),
        input.allowedGroupId,
        input.mcp ? 1 : 0,
        id,
      )
      .run();
  } catch (err) {
    mapDbError(err);
  }
}

export async function rotateClientSecret(db: D1Database, id: string): Promise<string> {
  const secret = randomToken();
  await db.prepare("UPDATE clients SET secret_hash = ? WHERE id = ?").bind(await hashToken(secret), id).run();
  return secret;
}

export async function deleteClient(db: D1Database, id: string): Promise<void> {
  await db.prepare("DELETE FROM clients WHERE id = ?").bind(id).run();
}

export async function verifyClientSecret(client: Client, secret: string): Promise<boolean> {
  return safeEqual(await hashToken(secret), client.secretHash);
}
