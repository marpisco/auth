import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { handleRequest } from "../src/app";
import { fallbackIssuer, resolveEnv } from "../src/lib/site";
import { TestBrowser } from "./helpers/browser";
import { authorizeUrl, newPkce } from "./helpers/oidc";
import { seedClient, seedUser, signIn } from "./helpers/seed";

/** One request through the app with some vars replaced (the test env has ISSUER and RP_ID set, the rest empty). */
async function fetchWith(vars: Partial<Env>, url: string, init: RequestInit = {}): Promise<Response> {
  const ctx = createExecutionContext();
  const res = await handleRequest(new Request(url, init), { ...env, ...vars }, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

describe("SITE_NAME and ADMIN_CONTACT", () => {
  it("default to the issuer's host and \"the admin\"", async () => {
    const body = await (await fetchWith({}, `${env.ISSUER}/signin`)).text();
    expect(body).toContain('<span class="d-prompt-id">guest@auth.example.test</span>');
    expect(body).toContain('<span class="d-prompt-cmd">@auth.example.test</span>');
    expect(body).toContain('data-site="auth.example.test"');
    expect(body).toContain("# no passkey yet? ask the admin for a setup link.");
  });
  it("render the configured values (production: marcopisco.com, Marco)", async () => {
    const body = await (await fetchWith({ SITE_NAME: "marcopisco.com", ADMIN_CONTACT: "Marco" }, `${env.ISSUER}/signin`)).text();
    expect(body).toContain('<span class="d-prompt-id">guest@marcopisco.com</span>');
    expect(body).toContain('<span class="ssh-cursor" aria-hidden="true"></span><span class="d-prompt-cmd">@marcopisco.com</span>');
    expect(body).toContain('data-site="marcopisco.com"');
    expect(body).toContain("# no passkey yet? ask Marco for a setup link.");
  });
  it("are escaped everywhere they are rendered", async () => {
    const body = await (await fetchWith({ SITE_NAME: `x"><script>a()</script>`, ADMIN_CONTACT: `<b>ops</b> & co` }, `${env.ISSUER}/signin`)).text();
    expect(body).not.toContain("<script>a()");
    expect(body).not.toContain("<b>ops</b>");
    expect(body).toContain('data-site="x&quot;&gt;&lt;script&gt;a()&lt;/script&gt;"');
    expect(body).toContain("guest@x&quot;&gt;&lt;script&gt;a()&lt;/script&gt;</span>");
    expect(body).toContain("ask &lt;b&gt;ops&lt;/b&gt; &amp; co for a setup link.");
  });
  it("the no-access page names the admin contact, escaped", async () => {
    const { client } = await seedClient();
    const b = new TestBrowser();
    await signIn(b, await seedUser());
    const url = `${env.ISSUER}${authorizeUrl(client, { challenge: (await newPkce()).challenge })}`;
    const headers = { Cookie: `__Host-session=${b.cookie("__Host-session")}` };
    const named = await (await fetchWith({ ADMIN_CONTACT: "Marco & <co>" }, url, { headers })).text();
    expect(named).toContain("ask Marco &amp; &lt;co&gt; to add you.");
  });
});

describe("issuer fallback when ISSUER is unset", () => {
  const unset = { ISSUER: "", RP_ID: "", SITE_NAME: "", ADMIN_CONTACT: "" };

  it("is the request's https origin; RP_ID and SITE_NAME are its host", () => {
    const r = resolveEnv({ ...env, ...unset }, new URL("https://auth.someone.workers.dev/signin"));
    expect(r).toMatchObject({ ISSUER: "https://auth.someone.workers.dev", RP_ID: "auth.someone.workers.dev", SITE_NAME: "auth.someone.workers.dev", ADMIN_CONTACT: "the admin" });
    expect(r.DB).toBe(env.DB);
  });
  it("stays https when the request came over http; local dev hosts keep their origin", () => {
    expect(fallbackIssuer(new URL("http://auth.someone.workers.dev/x"))).toBe("https://auth.someone.workers.dev");
    expect(fallbackIssuer(new URL("http://localhost:18788/x"))).toBe("http://localhost:18788");
    expect(fallbackIssuer(new URL("http://127.0.0.1:18788/x"))).toBe("http://127.0.0.1:18788");
  });
  it("configured values always win over the request's host", () => {
    const configured = { ...env, ISSUER: "https://auth.example.com", RP_ID: "example.com", SITE_NAME: "example.com", ADMIN_CONTACT: "Ana" };
    expect(resolveEnv(configured, new URL("https://other.workers.dev/"))).toBe(configured);
    expect(resolveEnv({ ...configured, RP_ID: "", SITE_NAME: "" }, new URL("https://other.workers.dev/"))).toMatchObject({
      ISSUER: "https://auth.example.com",
      RP_ID: "auth.example.com",
      SITE_NAME: "auth.example.com",
    });
  });
  it("discovery and the sign-in page use the Worker's own address", async () => {
    const base = "https://auth.someone.workers.dev";
    const d = await (await fetchWith(unset, `${base}/.well-known/openid-configuration`)).json<Record<string, string>>();
    expect(d.issuer).toBe(base);
    expect(d.token_endpoint).toBe(`${base}/oauth2/token`);
    const body = await (await fetchWith(unset, `${base}/signin`)).text();
    expect(body).toContain('<span class="d-prompt-id">guest@auth.someone.workers.dev</span>');
  });
  it("passkey options use the Worker's host as RP ID, and same-origin POSTs pass the Origin check", async () => {
    const base = "https://auth.someone.workers.dev";
    const page = await fetchWith(unset, `${base}/signin`);
    const csrf = page.headers.getSetCookie().find((c) => c.startsWith("__Host-csrf="))!.split(";")[0].split("=")[1];
    const res = await fetchWith(unset, `${base}/signin/options`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: base, Cookie: `__Host-csrf=${csrf}`, "X-CSRF-Token": csrf },
      body: "{}",
    });
    expect(res.status).toBe(200);
    expect((await res.json<{ rpId: string }>()).rpId).toBe("auth.someone.workers.dev");
  });
});

it("pages load the optional theme.css after the design and auth CSS", async () => {
  const body = await (await new TestBrowser().get("/signin")).text();
  const design = body.indexOf("/_design/");
  const auth = body.indexOf('href="/auth.css"');
  const theme = body.indexOf('href="/theme.css"');
  expect(design).toBeGreaterThan(-1);
  expect(auth).toBeGreaterThan(design);
  expect(theme).toBeGreaterThan(auth);
});
