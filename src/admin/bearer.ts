import { API_KEY_PREFIX, findApiKey, touchApiKey } from "../db/apiKeys";
import { getClient } from "../db/clients";
import { MCP_SCOPE } from "../oidc/access";
import { verifyOwnJwt } from "../oidc/keys";
import type { Actor } from "../db/audit";
import { getUser, type User } from "../db/users";
import { json } from "../lib/http";
import { nowS } from "../lib/time";

/** 401 for a missing, unknown or revoked credential; 403 for a valid one whose owner isn't an active admin. */
export type BearerResult = { ok: true; actor: Actor; user: User } | { ok: false; response: Response };

export function bearerToken(request: Request): string | null {
  const m = /^Bearer\s+(\S+)$/i.exec(request.headers.get("Authorization") ?? "");
  return m ? m[1] : null;
}

export function unauthorized(challenge = 'Bearer realm="auth"'): Response {
  return json({ error: "invalid_token" }, { status: 401, headers: { "WWW-Authenticate": challenge } });
}

export function forbidden(): Response {
  return json({ error: "forbidden" }, { status: 403 });
}

/** API keys ("ak_…") of active admins. */
export async function authenticateApiKey(env: Env, request: Request, challenge?: string): Promise<BearerResult> {
  const token = bearerToken(request);
  const key = token ? await findApiKey(env.DB, token) : null;
  if (!key) return { ok: false, response: unauthorized(challenge) };
  const user = await getUser(env.DB, key.ownerId);
  if (!user || user.disabled || !user.isAdmin) return { ok: false, response: forbidden() };
  await touchApiKey(env.DB, key, nowS());
  return { ok: true, actor: { userId: user.id, via: `api-key:${key.id}` }, user };
}

/**
 * /mcp accepts an API key, or an access token that auth issued to an app marked MCP, for an active admin.
 * The 401 challenge points at the protected-resource metadata so MCP clients can find the OAuth server.
 */
export async function authenticateMcp(env: Env, request: Request): Promise<BearerResult> {
  const challenge = `Bearer resource_metadata="${env.ISSUER}/.well-known/oauth-protected-resource/mcp"`;
  const token = bearerToken(request);
  if (!token) return { ok: false, response: unauthorized(challenge) };
  if (token.startsWith(API_KEY_PREFIX)) return authenticateApiKey(env, request, challenge);
  const payload = await verifyOwnJwt(env, token, { typ: "at+jwt" });
  const clientId = typeof payload?.client_id === "string" ? payload.client_id : null;
  const client = clientId ? await getClient(env.DB, clientId) : null;
  const scopes = typeof payload?.scope === "string" ? payload.scope.split(" ") : [];
  // Both: the app is an MCP client, and the token was granted the mcp scope (only MCP clients can get it).
  if (!payload?.sub || !client?.mcp || !scopes.includes(MCP_SCOPE)) return { ok: false, response: unauthorized(challenge) };
  const user = await getUser(env.DB, payload.sub);
  if (!user || user.disabled || !user.isAdmin) return { ok: false, response: forbidden() };
  return { ok: true, actor: { userId: user.id, via: `oauth:${client.id}` }, user };
}
