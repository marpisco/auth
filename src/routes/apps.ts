import { getClient } from "../db/clients";
import { logoVersion, parseLogo } from "../lib/logo";
import type { Ctx, Route } from "../lib/router";

/**
 * App logos for /account and the admin pages. Public (app names and logos aren't secret). A URL carrying the current
 * version is cached for a year; any other URL briefly. SVGs are sandboxed so a script inside can never run.
 */
async function logo(c: Ctx): Promise<Response> {
  const client = await getClient(c.env.DB, c.params.id);
  const parsed = client?.logo ? parseLogo(client.logo) : null;
  if (!client?.logo || !parsed) return new Response("not found", { status: 404, headers: { "Cache-Control": "public, max-age=60" } });
  const current = c.url.searchParams.get("v") === (await logoVersion(client.logo));
  return new Response(parsed.bytes, {
    headers: {
      "Content-Type": parsed.type,
      "Cache-Control": current ? "public, max-age=31536000, immutable" : "public, max-age=60",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export const appRoutes: Route[] = [{ method: "GET", path: "/apps/:id/logo", handler: logo }];
