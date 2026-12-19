// Admin JSON API, /api/v1. Bearer API keys of active admins only; no cookies, so CSRF does not apply.
import { authenticateApiKey } from "../admin/bearer";
import * as svc from "../admin/service";
import { ApiError, type ServiceContext } from "../admin/service";
import { json } from "../lib/http";
import type { Ctx, Route } from "../lib/router";

type Body = Record<string, unknown>;
type Op = (ctx: ServiceContext, c: Ctx, body: Body) => Promise<unknown>;

async function readBody(request: Request): Promise<Body | null> {
  if (request.method === "GET" || request.method === "DELETE") return {};
  const type = request.headers.get("Content-Type") ?? "";
  if (!type) return {};
  if (!type.startsWith("application/json")) return null;
  try {
    const v: unknown = await request.json();
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Body) : null;
  } catch {
    return null;
  }
}

function endpoint(op: Op, status = 200): Route["handler"] {
  return async (c) => {
    const auth = await authenticateApiKey(c.env, c.request);
    if (!auth.ok) return auth.response;
    const body = await readBody(c.request);
    if (!body) return json({ error: "invalid_request", message: "send a JSON object" }, { status: 400 });
    try {
      return json(await op({ db: c.env.DB, issuer: c.env.ISSUER, actor: auth.actor }, c, body), { status });
    } catch (err) {
      if (err instanceof ApiError) return json({ error: err.code, message: err.message }, { status: err.status });
      throw err;
    }
  };
}

const route = (method: Route["method"], path: string, op: Op, status?: number): Route => ({
  method,
  path: `/api/v1${path}`,
  csrf: false,
  handler: endpoint(op, status),
});

export const apiRoutes: Route[] = [
  route("GET", "/users", (s) => svc.apiListUsers(s)),
  route("POST", "/users", (s, _c, b) => svc.apiCreateUser(s, b), 201),
  route("PATCH", "/users/:id", (s, c, b) => svc.apiUpdateUser(s, c.params.id, b)),
  route("POST", "/users/:id/setup-links", (s, c) => svc.apiCreateSetupLink(s, c.params.id), 201),
  route("GET", "/groups", (s) => svc.apiListGroups(s)),
  route("POST", "/groups", (s, _c, b) => svc.apiCreateGroup(s, b), 201),
  route("DELETE", "/groups/:id", (s, c) => svc.apiDeleteGroup(s, c.params.id)),
  route("GET", "/groups/:id/members", (s, c) => svc.apiListMembers(s, c.params.id)),
  route("POST", "/groups/:id/members", (s, c, b) => svc.apiAddMember(s, c.params.id, b), 201),
  route("DELETE", "/groups/:id/members/:userId", (s, c) => svc.apiRemoveMember(s, c.params.id, c.params.userId)),
  route("GET", "/apps", (s) => svc.apiListApps(s)),
  route("POST", "/apps", (s, _c, b) => svc.apiCreateApp(s, b), 201),
  route("PATCH", "/apps/:id", (s, c, b) => svc.apiUpdateApp(s, c.params.id, b)),
  route("DELETE", "/apps/:id", (s, c) => svc.apiDeleteApp(s, c.params.id)),
  route("POST", "/apps/:id/secret", (s, c) => svc.apiRotateAppSecret(s, c.params.id)),
  route("GET", "/setup-links", (s) => svc.apiListSetupLinks(s)),
  route("DELETE", "/setup-links/:id", (s, c) => svc.apiDeleteSetupLink(s, c.params.id)),
  route("GET", "/sessions", (s) => svc.apiListSessions(s)),
  route("DELETE", "/sessions/:id", (s, c) => svc.apiRevokeSession(s, c.params.id)),
];
