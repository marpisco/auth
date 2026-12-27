import { validLogoDataUrl } from "../lib/logo";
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
  /** Open to every active user instead of allowedGroupId. */
  everyone: boolean;
  /** Where /account sends users to open the app (null: not listed). */
  launchUrl: string | null;
  /** data URL (PNG, SVG or WebP, ≤ 64 KB) served from /apps/<id>/logo. */
  logo: string | null;
  createdAt: number;
}

export type ClientInput = {
  id: string;
  name: string;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  allowedGroupId: string;
  mcp?: boolean;
  everyone?: boolean;
  launchUrl?: string | null;
  /** On update: undefined keeps the current logo, null removes it. */
  logo?: string | null;
};

export type InvalidClientKey =
  | "invalid-client"
  | "invalid-name"
  | "invalid-redirect"
  | "invalid-group"
  | "duplicate-client"
  | "invalid-launch"
  | "invalid-logo";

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
  everyone: number;
  launch_url: string | null;
  logo: string | null;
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
    everyone: r.everyone === 1,
    launchUrl: r.launch_url,
    logo: r.logo,
    createdAt: r.created_at,
  };
}

/**
 * A `*` for part of the first host label, for previews whose address changes with every build. At least three labels
 * must follow it, so a shared suffix such as workers.dev, where anyone can get a name, never matches.
 */
const WILDCARD_URI = /^https:\/\/[a-z0-9-]*\*[a-z0-9-]*(?:\.[a-z0-9-]+){3,}\/[^*]*$/;

/** Whether `uri` is registered: an exact match, or a wildcard entry with letters, digits and hyphens in place of `*`. */
export function matchesRedirectUri(registered: string[], uri: string): boolean {
  return registered.some((entry) => {
    if (!entry.includes("*")) return entry === uri;
    if (!WILDCARD_URI.test(entry)) return false;
    const [start, end] = entry.split("*") as [string, string];
    return uri.startsWith(start) && uri.endsWith(end) && /^[a-z0-9-]{1,63}$/.test(uri.slice(start.length, uri.length - end.length));
  });
}

/** Absolute https URL (or http on localhost / 127.0.0.1), no fragment, no userinfo. A `*` only as in WILDCARD_URI. */
export function validateRedirectUri(uri: string): boolean {
  if (uri.includes("*") && !WILDCARD_URI.test(uri)) return false;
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
  // an MCP grant reaches the admin tools, so its return address is always exact
  if (input.mcp && input.redirectUris.some((u) => u.includes("*"))) throw new InvalidClientError("invalid-redirect");
  if (input.launchUrl && (input.launchUrl.includes("*") || !validateRedirectUri(input.launchUrl))) throw new InvalidClientError("invalid-launch");
  if (input.logo && !validLogoDataUrl(input.logo)) throw new InvalidClientError("invalid-logo");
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
  const client: Client = {
    ...input,
    name: input.name.trim(),
    mcp: input.mcp ?? false,
    everyone: input.everyone ?? false,
    launchUrl: input.launchUrl || null,
    logo: input.logo || null,
    secretHash: await hashToken(secret),
    createdAt: nowS(),
  };
  try {
    await db
      .prepare(
        "INSERT INTO clients (id, name, secret_hash, redirect_uris, post_logout_redirect_uris, allowed_group_id, mcp, everyone, launch_url, logo, created_at) " +
          "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .bind(
        client.id,
        client.name,
        client.secretHash,
        JSON.stringify(client.redirectUris),
        JSON.stringify(client.postLogoutRedirectUris),
        client.allowedGroupId,
        client.mcp ? 1 : 0,
        client.everyone ? 1 : 0,
        client.launchUrl,
        client.logo,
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
      .prepare(
        "UPDATE clients SET name = ?, redirect_uris = ?, post_logout_redirect_uris = ?, allowed_group_id = ?, mcp = ?, everyone = ?, launch_url = ? WHERE id = ?",
      )
      .bind(
        input.name.trim(),
        JSON.stringify(input.redirectUris),
        JSON.stringify(input.postLogoutRedirectUris),
        input.allowedGroupId,
        input.mcp ? 1 : 0,
        input.everyone ? 1 : 0,
        input.launchUrl || null,
        id,
      )
      .run();
    if (input.logo !== undefined) await db.prepare("UPDATE clients SET logo = ? WHERE id = ?").bind(input.logo, id).run();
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

/** Apps a user can open from /account: a launch URL, not MCP, and open to everyone or to one of the user's groups. */
export async function listUserApps(db: D1Database, userId: string): Promise<Client[]> {
  const { results } = await db
    .prepare(
      `SELECT * FROM clients WHERE launch_url IS NOT NULL AND mcp = 0
       AND (everyone = 1 OR allowed_group_id IN (SELECT group_id FROM memberships WHERE user_id = ?))
       ORDER BY name`,
    )
    .bind(userId)
    .all<ClientRow>();
  return results.map(toClient);
}
