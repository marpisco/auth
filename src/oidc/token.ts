import { TOKEN_TTL_S } from "../config";
import { getClient, verifyClientSecret, type Client } from "../db/clients";
import { consumeAuthCode } from "../db/codes";
import { canUseApp } from "./access";
import { getUser, groupNamesForUser } from "../db/users";
import { json } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { nowS } from "../lib/time";
import { randomToken, safeEqual } from "../lib/tokens";
import { userClaims } from "./claims";
import { signJwt } from "./keys";
import { isValidVerifier, s256 } from "./pkce";

const NO_CACHE = { "Cache-Control": "no-store", Pragma: "no-cache" };

function tokenError(error: string, status = 400, extra: Record<string, string> = {}): Response {
  return json({ error }, { status, headers: { ...NO_CACHE, ...extra } });
}

function formDecode(s: string): string {
  return decodeURIComponent(s.replace(/\+/g, " "));
}

export async function authenticateClient(
  db: D1Database,
  request: Request,
  form: URLSearchParams,
): Promise<{ client: Client; method: "basic" | "post" } | { error: "invalid_client" | "invalid_request"; basic: boolean }> {
  const header = request.headers.get("Authorization");
  const basic = header !== null && /^basic /i.test(header);
  const hasPost = form.has("client_secret");
  if (basic && hasPost) return { error: "invalid_request", basic };

  let id: string;
  let secret: string;
  if (basic) {
    try {
      const decoded = atob(header!.slice(6).trim());
      const i = decoded.indexOf(":");
      if (i < 0) return { error: "invalid_client", basic };
      id = formDecode(decoded.slice(0, i));
      secret = formDecode(decoded.slice(i + 1));
    } catch {
      return { error: "invalid_client", basic };
    }
  } else if (hasPost) {
    id = form.get("client_id") ?? "";
    secret = form.get("client_secret") ?? "";
  } else {
    return { error: "invalid_client", basic };
  }
  const client = id ? await getClient(db, id) : null;
  if (!client || !(await verifyClientSecret(client, secret))) return { error: "invalid_client", basic };
  return { client, method: basic ? "basic" : "post" };
}

async function token(c: Ctx): Promise<Response> {
  const db = c.env.DB;
  if (!(c.request.headers.get("Content-Type") ?? "").startsWith("application/x-www-form-urlencoded")) return tokenError("invalid_request");
  const form = new URLSearchParams(await c.request.text());

  const auth = await authenticateClient(db, c.request, form);
  if ("error" in auth) {
    if (auth.error === "invalid_request") return tokenError("invalid_request");
    return tokenError("invalid_client", 401, auth.basic ? { "WWW-Authenticate": 'Basic realm="auth"' } : {});
  }
  const client = auth.client;

  if (form.get("grant_type") !== "authorization_code") return tokenError("unsupported_grant_type");
  const code = form.get("code");
  const redirectUri = form.get("redirect_uri");
  const verifier = form.get("code_verifier");
  if (!code || !redirectUri || !verifier || !isValidVerifier(verifier)) return tokenError("invalid_request");

  // The code is spent from here on, even if a later check fails.
  const row = await consumeAuthCode(db, code, client.id, nowS());
  if (!row) return tokenError("invalid_grant");
  if (row.client_id !== client.id || row.redirect_uri !== redirectUri || !safeEqual(await s256(verifier), row.code_challenge)) {
    return tokenError("invalid_grant");
  }
  const user = await getUser(db, row.user_id);
  if (!user || !(await canUseApp(db, user, client))) return tokenError("invalid_grant");

  const scope = row.scope.split(" ");
  const iat = nowS();
  const exp = iat + TOKEN_TTL_S;
  const claims = userClaims(user, await groupNamesForUser(db, user.id), scope);
  // An ID token only for OpenID requests (MCP clients ask for plain OAuth "mcp" access).
  const idToken = scope.includes("openid")
    ? await signJwt(c.env, { ...claims, iss: c.env.ISSUER, aud: client.id, sub: user.id, iat, exp, nonce: row.nonce }, "JWT")
    : undefined;
  const accessToken = await signJwt(
    c.env,
    { iss: c.env.ISSUER, aud: client.id, client_id: client.id, sub: user.id, scope: row.scope, jti: randomToken(16), iat, exp },
    "at+jwt",
  );
  return json(
    { access_token: accessToken, token_type: "Bearer", expires_in: TOKEN_TTL_S, id_token: idToken, scope: row.scope },
    { headers: NO_CACHE },
  );
}

export const tokenRoutes: Route[] = [{ method: "POST", path: "/oauth2/token", csrf: false, handler: token }];
