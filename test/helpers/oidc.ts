import { env, exports } from "cloudflare:workers";
import type { Client } from "../../src/db/clients";
import { s256 } from "../../src/oidc/pkce";
import { randomToken } from "../../src/lib/tokens";
import type { TestBrowser } from "./browser";

export async function newPkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = randomToken(32);
  return { verifier, challenge: await s256(verifier) };
}

/** Path + query of an authorize request (defaults: the client's first redirect URI, all scopes). */
export function authorizeUrl(
  client: Client,
  p: { challenge: string; state?: string; nonce?: string; redirectUri?: string; scope?: string; extra?: Record<string, string> },
): string {
  const q = new URLSearchParams({
    response_type: "code",
    client_id: client.id,
    redirect_uri: p.redirectUri ?? client.redirectUris[0],
    scope: p.scope ?? "openid email profile groups",
    state: p.state ?? "state-1",
    nonce: p.nonce ?? "nonce-1",
    code_challenge: p.challenge,
    code_challenge_method: "S256",
  });
  for (const [k, v] of Object.entries(p.extra ?? {})) q.set(k, v);
  return `/oauth2/authorize?${q}`;
}

export async function getCode(b: TestBrowser, client: Client) {
  const { verifier, challenge } = await newPkce();
  const state = randomToken(8), nonce = randomToken(8), redirectUri = client.redirectUris[0];
  const r = await b.get(authorizeUrl(client, { challenge, state, nonce, redirectUri }));
  if (r.status !== 302) throw new Error(`authorize answered ${r.status}`);
  const code = new URL(r.headers.get("location")!).searchParams.get("code");
  if (!code) throw new Error("no code");
  return { code, verifier, nonce, state, redirectUri };
}


/** POST /oauth2/token as the client would (no cookies, no Origin). */
export async function exchange(p: {
  code: string; client: Client; secret: string; verifier: string; redirectUri: string; auth?: "basic" | "post";
}): Promise<Response> {
  const form = new URLSearchParams({ grant_type: "authorization_code", code: p.code, redirect_uri: p.redirectUri, code_verifier: p.verifier });
  const headers: Record<string, string> = { "Content-Type": "application/x-www-form-urlencoded" };
  if ((p.auth ?? "basic") === "basic") {
    headers.Authorization = `Basic ${btoa(`${encodeURIComponent(p.client.id)}:${encodeURIComponent(p.secret)}`)}`;
  } else {
    form.set("client_id", p.client.id);
    form.set("client_secret", p.secret);
  }
  return exports.default.fetch(new Request(`${env.ISSUER}/oauth2/token`, { method: "POST", headers, body: form.toString() }));
}
