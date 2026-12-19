import type { Session } from "../db/sessions";

export interface Ctx {
  request: Request;
  env: Env;
  exec: ExecutionContext;
  url: URL;
  params: Record<string, string>;
  session: Session | null;
  csrf: string;
}

export type Handler = (c: Ctx) => Promise<Response>;

export interface Route {
  method: "GET" | "POST" | "PATCH" | "DELETE";
  path: string;
  handler: Handler;
  auth?: "user" | "admin";
  csrf?: false;
}

const patterns = new WeakMap<Route, URLPattern>();

function patternFor(route: Route): URLPattern {
  let p = patterns.get(route);
  if (!p) {
    p = new URLPattern({ pathname: route.path });
    patterns.set(route, p);
  }
  return p;
}

export function matchRoute(
  routes: Route[],
  method: string,
  url: URL,
): { route: Route; params: Record<string, string> } | "method_not_allowed" | null {
  let pathMatched = false;
  for (const route of routes) {
    const m = patternFor(route).exec({ pathname: url.pathname });
    if (!m) continue;
    pathMatched = true;
    if (route.method === method || (method === "HEAD" && route.method === "GET")) {
      const params: Record<string, string> = {};
      for (const [k, v] of Object.entries(m.pathname.groups)) if (v !== undefined) params[k] = v;
      return { route, params };
    }
  }
  return pathMatched ? "method_not_allowed" : null;
}
