import { escapeHtml, notice } from "@marpisco/design";
import { SCOPES } from "../config";
import { getClient, type Client, matchesRedirectUri } from "../db/clients";
import { createAuthCode } from "../db/codes";
import { getGroup } from "../db/groups";
import { canUseApp, MCP_SCOPE } from "./access";
import { html, redirect } from "../lib/http";
import { nowS } from "../lib/time";
import type { Ctx, Route } from "../lib/router";
import { recentlyVerified } from "../lib/guard";
import { errorPage, layout } from "../views/layout";
import { isValidChallenge } from "./pkce";

export type AuthorizeCheck =
  | { kind: "page"; status: 400; message: string }
  | { kind: "redirect"; redirectUri: string; error: string; state?: string }
  | {
      kind: "ok";
      client: Client;
      redirectUri: string;
      scope: string[];
      state: string;
      nonce: string;
      codeChallenge: string;
      /** prompt=none: never show UI, answer login_required / access_denied instead. */
      promptNone: boolean;
      /** prompt=login: sign in again even with a session. */
      promptLogin: boolean;
      /** max_age in seconds, or null when absent. */
      maxAge: number | null;
    };

const page = (message: string): AuthorizeCheck => ({ kind: "page", status: 400, message });
/** Cloudflare Access sends a ~870-char state. */
const MAX_STATE_LENGTH = 2048;
const MAX_NONCE_LENGTH = 512;
/** max_age: a non-negative integer of seconds; 10 digits is over 300 years. */
const MAX_AGE = /^\d{1,10}$/;

/** Order matters: nothing redirects until the client and its redirect URI are known good. */
export async function checkAuthorizeRequest(db: D1Database, q: URLSearchParams): Promise<AuthorizeCheck> {
  const seen = new Set<string>();
  for (const key of q.keys()) {
    if (seen.has(key)) return page("invalid request: a parameter appears more than once.");
    seen.add(key);
  }
  const clientId = q.get("client_id") ?? "";
  const client = clientId ? await getClient(db, clientId) : null;
  if (!client) return page("unknown app. the link that sent you here is wrong.");
  const redirectUri = q.get("redirect_uri") ?? "";
  if (!matchesRedirectUri(client.redirectUris, redirectUri)) return page("this app's return address isn't registered.");

  const state = q.get("state") || undefined;
  const fail = (error: string, withState = true): AuthorizeCheck => ({ kind: "redirect", redirectUri, error, state: withState ? state : undefined });
  if (q.get("response_type") !== "code") return fail("unsupported_response_type");
  const scope = [...new Set((q.get("scope") ?? "").split(" ").filter(Boolean))];
  // MCP clients are plain OAuth clients: "mcp" (or nothing), no openid needed. Everyone else is OIDC.
  const allowed: readonly string[] = client.mcp ? [...SCOPES, MCP_SCOPE] : SCOPES;
  if ((!client.mcp && !scope.includes("openid")) || !scope.every((s) => allowed.includes(s))) return fail("invalid_scope");
  if (client.mcp && scope.length === 0) scope.push(MCP_SCOPE);
  if (!state || state.length > MAX_STATE_LENGTH) return fail("invalid_request", false);
  // nonce is optional in the code flow (OIDC Core 3.1.2.1); PKCE S256 stays required. "" = no nonce claim.
  const nonce = q.get("nonce") ?? "";
  const codeChallenge = q.get("code_challenge") ?? "";
  if (nonce.length > MAX_NONCE_LENGTH || q.get("code_challenge_method") !== "S256" || !isValidChallenge(codeChallenge)) return fail("invalid_request");
  // OIDC Core 3.1.2.1: "none" with any other prompt value is an error. consent / select_account need no UI here.
  const prompt = new Set((q.get("prompt") ?? "").split(" ").filter(Boolean));
  if (prompt.has("none") && prompt.size > 1) return fail("invalid_request");
  const maxAgeParam = q.get("max_age");
  if (maxAgeParam !== null && !MAX_AGE.test(maxAgeParam)) return fail("invalid_request");
  const maxAge = maxAgeParam === null ? null : Number(maxAgeParam);
  return { kind: "ok", client, redirectUri, scope, state, nonce, codeChallenge, promptNone: prompt.has("none"), promptLogin: prompt.has("login"), maxAge };
}

function back(redirectUri: string, params: Record<string, string | undefined>): Response {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) url.searchParams.set(k, v);
  return redirect(url.toString(), 302);
}

/**
 * Sign-in, coming back to this same request. prompt=login and max_age are dropped from return_to: the sign-in just
 * happened, and keeping them would send the user round again (max_age=0 forever). auth_time in the ID token still
 * tells the client when it was. `reauth` makes /signin show its prompt to a user who already has a session.
 */
function toSignin(c: Ctx, check: { promptLogin: boolean; maxAge: number | null }, reauth: boolean): Response {
  let search = c.url.search;
  if (check.promptLogin || check.maxAge !== null) {
    const q = new URLSearchParams(search);
    q.delete("max_age");
    const prompt = (q.get("prompt") ?? "").split(" ").filter((p) => p && p !== "login");
    if (prompt.length) q.set("prompt", prompt.join(" "));
    else q.delete("prompt");
    search = q.size ? `?${q}` : "";
  }
  return redirect(`/signin?return_to=${encodeURIComponent(c.url.pathname + search)}${reauth ? "&reauth=1" : ""}`, 302);
}

async function authorize(c: Ctx): Promise<Response> {
  const check = await checkAuthorizeRequest(c.env.DB, c.url.searchParams);
  if (check.kind === "page") return errorPage(c, check.status, "can't continue", check.message);
  if (check.kind === "redirect") return back(check.redirectUri, { error: check.error, state: check.state, iss: c.env.ISSUER });

  const fail = (error: string) => back(check.redirectUri, { error, state: check.state, iss: c.env.ISSUER });
  const session = c.session;
  if (!session) return check.promptNone ? fail("login_required") : toSignin(c, check, false);
  // max_age=0 always asks again, like prompt=login (a session is never 0 seconds old by the time it's used).
  const tooOld = check.maxAge !== null && (check.maxAge === 0 || nowS() - session.createdAt > check.maxAge);
  // An MCP grant reaches the admin tools (setup links among them), so it needs a recent check like the admin pages do:
  // a stale (possibly stolen) session signs in again first. The new session is fresh, so the second pass goes through.
  const staleForMcp = check.client.mcp && !recentlyVerified(session);
  if (check.promptLogin || tooOld || staleForMcp) return check.promptNone ? fail("login_required") : toSignin(c, check, true);
  const user = session.user;
  if (!(await canUseApp(c.env.DB, user, check.client))) {
    if (check.promptNone) return fail("access_denied");
    const group = await getGroup(c.env.DB, check.client.allowedGroupId);
    const message = check.client.mcp
      ? "<p>no access: this app is for admins only.</p>"
      : `<p>no access: your account isn't in the group this app needs (<code>${escapeHtml(group?.name ?? "?")}</code>). ask ${escapeHtml(c.env.ADMIN_CONTACT)} to add you.</p>`;
    const body = `<h1>no access</h1>${notice({ kind: "error", html: message })}<p><a href="/account">go to your account</a></p>`;
    return html(layout({ title: "no access", body, user, path: "/oauth2/authorize", csrf: c.csrf }), { status: 403 });
  }
  const code = await createAuthCode(c.env.DB, {
    clientId: check.client.id,
    userId: user.id,
    redirectUri: check.redirectUri,
    scope: check.scope.join(" "),
    nonce: check.nonce,
    codeChallenge: check.codeChallenge,
    // Sessions are only created by signing in, so the session's age is the authentication's age.
    authTime: session.createdAt,
    sessionId: session.id,
  });
  return back(check.redirectUri, { code, state: check.state, iss: c.env.ISSUER });
}

export const authorizeRoutes: Route[] = [{ method: "GET", path: "/oauth2/authorize", handler: authorize }];
