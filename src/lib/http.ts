const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

export function html(
  body: string,
  init: { status?: number; headers?: HeadersInit; formActionOrigins?: string[] } = {},
): Response {
  const headers = new Headers(init.headers);
  const csp = init.formActionOrigins?.length
    ? CSP.replace("form-action 'self'", `form-action 'self' ${init.formActionOrigins.join(" ")}`)
    : CSP;
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Content-Security-Policy", csp);
  headers.set("Referrer-Policy", "same-origin");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Cache-Control", "no-store");
  return new Response(body, { status: init.status ?? 200, headers });
}

export function json(data: unknown, init: { status?: number; headers?: HeadersInit } = {}): Response {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  if (!headers.has("Cache-Control")) headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(JSON.stringify(data), { status: init.status ?? 200, headers });
}

export function redirect(location: string, status: 302 | 303 = 303): Response {
  return new Response(null, {
    status,
    headers: { Location: location, "Cache-Control": "no-store", "Referrer-Policy": "same-origin" },
  });
}

/** A local path (+ query) on the issuer's origin, or /account. Blocks open redirects. */
export function safeReturnTo(value: string | null, issuer: string): string {
  const fallback = "/account";
  if (!value || !value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) return fallback;
  try {
    const origin = new URL(issuer).origin;
    const url = new URL(value, origin);
    // Dot segments can normalise into a leading "//" (e.g. "/.//evil.example"), which browsers read as another host.
    if (url.origin !== origin || url.pathname.startsWith("//")) return fallback;
    return url.pathname + url.search;
  } catch {
    return fallback;
  }
}
