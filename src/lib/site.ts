// Instance settings a fresh deploy may leave empty, filled in per request.
// Cloudflare only sends this Worker the hosts it is configured for (workers.dev or a custom domain), so the request's
// host is one of them. With a custom domain as well as workers.dev, set ISSUER and RP_ID so there is one issuer.

export const DEFAULT_ADMIN_CONTACT = "the admin";

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** The request's own origin, always https except on a local dev host. */
export function fallbackIssuer(url: URL): string {
  return LOCAL_HOSTS.has(url.hostname) ? url.origin : `https://${url.host}`;
}

/** env with ISSUER, RP_ID, SITE_NAME and ADMIN_CONTACT set: configured values win, defaults fill the gaps. */
export function resolveEnv(env: Env, url: URL): Env {
  if (env.ISSUER && env.RP_ID && env.SITE_NAME && env.ADMIN_CONTACT) return env;
  const issuer = env.ISSUER || fallbackIssuer(url);
  const host = new URL(issuer).hostname;
  return {
    ...env,
    ISSUER: issuer,
    RP_ID: env.RP_ID || host,
    SITE_NAME: env.SITE_NAME || host,
    ADMIN_CONTACT: env.ADMIN_CONTACT || DEFAULT_ADMIN_CONTACT,
  };
}
