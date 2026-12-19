import { useApiKey } from "../db/apiKeys";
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
  const key = token ? await useApiKey(env.DB, token, nowS()) : null;
  if (!key) return { ok: false, response: unauthorized(challenge) };
  const user = await getUser(env.DB, key.ownerId);
  if (!user || user.disabled || !user.isAdmin) return { ok: false, response: forbidden() };
  return { ok: true, actor: { userId: user.id, via: `api-key:${key.id}` }, user };
}
