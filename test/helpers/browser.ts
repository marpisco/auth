import { env, exports } from "cloudflare:workers";

/** Minimal browser: cookie jar, manual redirects, Origin and CSRF token on POSTs. */
export class TestBrowser {
  private jar = new Map<string, string>();
  readonly base: string;
  /** Each browser gets its own client IP (benchmarking range), so per-IP limits don't leak between tests. */
  readonly ip = `198.18.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;

  constructor(base: string = env.ISSUER) {
    this.base = base;
  }

  cookie(name: string): string | undefined {
    return this.jar.get(name);
  }

  setCookie(name: string, value: string): void {
    this.jar.set(name, value);
  }

  async get(path: string, headers: Record<string, string> = {}): Promise<Response> {
    return this.send(path, { method: "GET", headers });
  }

  async postForm(
    path: string,
    fields: Record<string, string>,
    opts: { csrf?: boolean; origin?: string | null } = {},
  ): Promise<Response> {
    await this.ensureCsrf();
    const body = new URLSearchParams(fields);
    if (opts.csrf !== false) body.set("csrf", this.jar.get("__Host-csrf")!);
    return this.send(path, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", ...this.originHeader(opts.origin) },
      body: body.toString(),
    });
  }

  async postJson(
    path: string,
    body: unknown,
    opts: { csrf?: boolean; origin?: string | null; headers?: Record<string, string> } = {},
  ): Promise<Response> {
    await this.ensureCsrf();
    const headers: Record<string, string> = { "Content-Type": "application/json", ...this.originHeader(opts.origin), ...opts.headers };
    if (opts.csrf !== false) headers["X-CSRF-Token"] = this.jar.get("__Host-csrf")!;
    return this.send(path, { method: "POST", headers, body: JSON.stringify(body) });
  }

  /** A multipart form post (file uploads); adds the CSRF field and Origin like postForm. */
  async postMultipart(path: string, form: FormData): Promise<Response> {
    await this.ensureCsrf();
    form.set("csrf", this.jar.get("__Host-csrf")!);
    const body = new Response(form);
    return this.send(path, {
      method: "POST",
      headers: { "Content-Type": body.headers.get("Content-Type")!, ...this.originHeader(undefined) },
      body: await body.arrayBuffer(),
    });
  }

  private originHeader(origin: string | null | undefined): Record<string, string> {
    if (origin === null) return {};
    return { Origin: origin ?? new URL(this.base).origin };
  }

  private async ensureCsrf(): Promise<void> {
    if (!this.jar.has("__Host-csrf")) await this.get("/signin");
  }

  private async send(path: string, init: { method: string; headers: Record<string, string>; body?: BodyInit }): Promise<Response> {
    const headers = new Headers(init.headers);
    if (!headers.has("CF-Connecting-IP")) headers.set("CF-Connecting-IP", this.ip);
    if (this.jar.size > 0) headers.set("Cookie", [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "));
    const res = await exports.default.fetch(new Request(new URL(path, this.base), { ...init, headers, redirect: "manual" }));
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(";");
      const i = pair.indexOf("=");
      const name = pair.slice(0, i).trim();
      const value = pair.slice(i + 1).trim();
      const expired = attrs.some((a) => a.trim().toLowerCase() === "max-age=0");
      if (expired) this.jar.delete(name);
      else this.jar.set(name, value);
    }
    return res;
  }
}
