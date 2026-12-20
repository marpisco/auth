import { COOKIES, SESSION_TTL_S } from "./config";
import { getSessionByToken } from "./db/sessions";
import { parseCookies, serializeCookie } from "./lib/cookies";
import { csrfOk, isSameOrigin } from "./lib/guard";
import { json, redirect } from "./lib/http";
import { matchRoute, type Ctx, type Route } from "./lib/router";
import { nowS } from "./lib/time";
import { resolveEnv } from "./lib/site";
import { randomToken } from "./lib/tokens";
import { accountRoutes } from "./routes/account";
import { adminApiKeyRoutes } from "./routes/admin/apiKeys";
import { adminClientRoutes } from "./routes/admin/clients";
import { apiRoutes } from "./routes/api";
import { mcpRoutes } from "./routes/mcp";
import { appRoutes } from "./routes/apps";
import { adminGroupRoutes } from "./routes/admin/groups";
import { adminSessionRoutes } from "./routes/admin/sessions";
import { adminSetupLinkRoutes } from "./routes/admin/setupLinks";
import { adminUserRoutes } from "./routes/admin/users";
import { homeRoutes } from "./routes/home";
import { setupRoutes } from "./routes/setup";
import { signinRoutes } from "./routes/signin";
import { authorizeRoutes } from "./oidc/authorize";
import { discoveryRoutes } from "./oidc/discovery";
import { logoutRoutes } from "./oidc/logout";
import { tokenRoutes } from "./oidc/token";
import { userinfoRoutes } from "./oidc/userinfo";
import { errorPage } from "./views/layout";

const routes: Route[] = [
  ...homeRoutes,
  ...signinRoutes,
  ...setupRoutes,
  ...accountRoutes,
  ...adminUserRoutes,
  ...adminGroupRoutes,
  ...adminClientRoutes,
  ...adminSetupLinkRoutes,
  ...adminSessionRoutes,
  ...adminApiKeyRoutes,
  ...apiRoutes,
  ...mcpRoutes,
  ...appRoutes,
  ...discoveryRoutes,
  ...authorizeRoutes,
  ...tokenRoutes,
  ...userinfoRoutes,
  ...logoutRoutes,
];

async function submittedCsrf(request: Request): Promise<string | null> {
  const header = request.headers.get("X-CSRF-Token");
  if (header) return header;
  const type = request.headers.get("Content-Type") ?? "";
  if (!type.startsWith("application/x-www-form-urlencoded") && !type.startsWith("multipart/form-data")) return null;
  let form: FormData;
  try {
    form = await request.clone().formData();
  } catch {
    return null; // a malformed body is a failed CSRF check (403), not a server error
  }
  const value = form.get("csrf");
  return typeof value === "string" ? value : null;
}

async function dispatch(c: Ctx, match: ReturnType<typeof matchRoute>, csrfCookie: string | undefined): Promise<Response> {
  const isApi = c.url.pathname.startsWith("/api/");
  if (match === null) return isApi ? json({ error: "not_found" }, { status: 404 }) : errorPage(c, 404, "not found", "there is nothing at this address.");
  if (match === "method_not_allowed") {
    return isApi ? json({ error: "method_not_allowed" }, { status: 405 }) : errorPage(c, 405, "method not allowed", "this address doesn't accept that request.");
  }
  const { route, params } = match;
  c.params = params;

  if (route.method !== "GET" && route.csrf !== false) {
    if (!isSameOrigin(c.request, c.env.ISSUER) || !csrfOk(csrfCookie, await submittedCsrf(c.request))) {
      return errorPage(c, 403, "request refused", "this form expired or came from another site. go back, reload the page and try again.");
    }
  }
  if (route.auth && !c.session) {
    if (route.method === "GET") return redirect(`/signin?return_to=${encodeURIComponent(c.url.pathname + c.url.search)}`);
    return errorPage(c, 403, "signed out", "sign in again, then retry.");
  }
  if (route.auth === "admin" && !c.session!.user.isAdmin) {
    return errorPage(c, 403, "no access", "this page is for admins only.");
  }
  return route.handler(c);
}

export async function handleRequest(request: Request, rawEnv: Env, exec: ExecutionContext): Promise<Response> {
  const url = new URL(request.url);
  const env = resolveEnv(rawEnv, url);
  const cookies = parseCookies(request.headers.get("Cookie"));
  const csrfCookie = cookies.get(COOKIES.csrf);
  const csrf = csrfCookie ?? randomToken();
  const c: Ctx = { request, env, exec, url, params: {}, session: null, csrf };

  const match = matchRoute(routes, request.method, url);
  let res: Response;
  try {
    const token = cookies.get(COOKIES.session);
    if (token) c.session = await getSessionByToken(env.DB, token, nowS());
    res = await dispatch(c, match, csrfCookie);
  } catch (err) {
    // The route pattern, not the path: paths can hold setup-link tokens.
    const route = typeof match === "object" && match !== null ? match.route.path : "unmatched";
    console.error(JSON.stringify({ message: err instanceof Error ? err.message : "error", route }));
    res = errorPage(c, 500, "something went wrong", "try again in a moment.");
  }
  // Browser pages get the CSRF cookie; API calls from apps (csrf: false) and publicly cached
  // answers (discovery, JWKS) never carry one.
  const apiRoute = (typeof match === "object" && match !== null && match.route.csrf === false) || url.pathname.startsWith("/api/");
  if (!csrfCookie && !apiRoute && !(res.headers.get("Cache-Control") ?? "").startsWith("public")) {
    res = new Response(res.body, res);
    res.headers.append("Set-Cookie", serializeCookie(COOKIES.csrf, csrf, SESSION_TTL_S));
  }
  return res;
}
