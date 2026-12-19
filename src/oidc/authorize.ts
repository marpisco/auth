import { escapeHtml, notice } from "@marpisco/design";
import { SCOPES } from "../config";
import { getClient, type Client } from "../db/clients";
import { createAuthCode } from "../db/codes";
import { getGroup } from "../db/groups";
import { canUseApp, MCP_SCOPE } from "./access";
import { html, redirect } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { errorPage, layout } from "../views/layout";
import { isValidChallenge } from "./pkce";

export type AuthorizeCheck =
  | { kind: "page"; status: 400; message: string }
  | { kind: "redirect"; redirectUri: string; error: string; state?: string }
  | { kind: "ok"; client: Client; redirectUri: string; scope: string[]; state: string; nonce: string; codeChallenge: string };

const page = (message: string): AuthorizeCheck => ({ kind: "page", status: 400, message });
/** Cloudflare Access sends a ~870-char state. */
const MAX_STATE_LENGTH = 2048;
const MAX_NONCE_LENGTH = 512;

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
  if (!client.redirectUris.includes(redirectUri)) return page("this app's return address isn't registered.");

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
  return { kind: "ok", client, redirectUri, scope, state, nonce, codeChallenge };
}

function back(redirectUri: string, params: Record<string, string | undefined>): Response {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) url.searchParams.set(k, v);
  return redirect(url.toString(), 302);
}

async function authorize(c: Ctx): Promise<Response> {
  const check = await checkAuthorizeRequest(c.env.DB, c.url.searchParams);
  if (check.kind === "page") return errorPage(c, check.status, "can't continue", check.message);
  if (check.kind === "redirect") return back(check.redirectUri, { error: check.error, state: check.state, iss: c.env.ISSUER });

  if (!c.session) return redirect(`/signin?return_to=${encodeURIComponent(c.url.pathname + c.url.search)}`, 302);
  const user = c.session.user;
  if (!(await canUseApp(c.env.DB, user, check.client))) {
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
  });
  return back(check.redirectUri, { code, state: check.state, iss: c.env.ISSUER });
}

export const authorizeRoutes: Route[] = [{ method: "GET", path: "/oauth2/authorize", handler: authorize }];
