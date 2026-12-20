import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { getSigningKey, signJwt, verifyOwnJwt } from "../src/oidc/keys";
import { nowS } from "../src/lib/time";
import { TestBrowser } from "./helpers/browser";

it("discovery matches C2 and is cacheable for an hour", async () => {
  const r = await new TestBrowser().get("/.well-known/openid-configuration");
  expect(r.headers.get("cache-control")).toBe("public, max-age=3600");
  const d = await r.json<Record<string, unknown>>();
  expect(d.issuer).toBe(env.ISSUER);
  expect(d.authorization_endpoint).toBe(`${env.ISSUER}/oauth2/authorize`);
  expect(d.token_endpoint).toBe(`${env.ISSUER}/oauth2/token`);
  expect(d.userinfo_endpoint).toBe(`${env.ISSUER}/oauth2/userinfo`);
  expect(d.jwks_uri).toBe(`${env.ISSUER}/oauth2/jwks`);
  expect(d.end_session_endpoint).toBe(`${env.ISSUER}/oauth2/logout`);
  expect(d.code_challenge_methods_supported).toEqual(["S256"]);
  expect(d.token_endpoint_auth_methods_supported).toEqual(["client_secret_basic", "client_secret_post"]);
  expect(d.id_token_signing_alg_values_supported).toEqual(["ES256"]);
  expect(d.scopes_supported).toEqual(["openid", "email", "profile", "groups"]);
  expect(d.claims_supported).toContain("auth_time");
  expect(d.claims_supported).toContain("sid");
  expect(r.headers.getSetCookie()).toEqual([]);
});
it("JWKS has one public ES256 key and no private part", async () => {
  const r = await new TestBrowser().get("/oauth2/jwks");
  expect(r.headers.get("cache-control")).toBe("public, max-age=3600");
  const { keys } = await r.json<{ keys: Record<string, unknown>[] }>();
  expect(keys).toHaveLength(1);
  expect(keys[0]).toMatchObject({ kty: "EC", crv: "P-256", alg: "ES256", use: "sig" });
  expect(keys[0].kid).toBe(JSON.parse(env.SIGNING_KEY).kid);
  expect(keys[0].d).toBeUndefined();
});
it("signJwt verifies against the published JWKS, wrong typ is rejected", async () => {
  const t = await signJwt(env, { iss: env.ISSUER, sub: "usr_x", exp: nowS() + 60 }, "JWT");
  expect(await verifyOwnJwt(env, t, { typ: "JWT" })).toMatchObject({ sub: "usr_x" });
  expect(await verifyOwnJwt(env, t, { typ: "at+jwt" })).toBeNull();
  expect(await verifyOwnJwt(env, "not.a.jwt", { typ: "JWT" })).toBeNull();
});
it("other issuer is rejected", async () => {
  const t = await signJwt(env, { iss: "https://evil.example", sub: "usr_x", exp: nowS() + 60 }, "JWT");
  expect(await verifyOwnJwt(env, t, { typ: "JWT" })).toBeNull();
});
it("expired token: rejected unless ignoreExpiry", async () => {
  const t = await signJwt(env, { iss: env.ISSUER, sub: "usr_x", exp: nowS() - 10 }, "JWT");
  expect(await verifyOwnJwt(env, t, { typ: "JWT" })).toBeNull();
  expect(await verifyOwnJwt(env, t, { typ: "JWT", ignoreExpiry: true })).toMatchObject({ sub: "usr_x" });
});
it.each([
  ['{"kty":"EC","d":"SECRETPART', "broken JSON"],
  ['{"kty":"EC","crv":"P-256","d":"SECRETPART","x":"bad","y":"bad"}', "bad key"],
  ["SECRETPART", "not JSON"],
])("a bad SIGNING_KEY fails with a fixed message that holds no part of it (%s, %s)", async (secret) => {
  const err = await getSigningKey({ ...env, SIGNING_KEY: secret }).then(() => null, (e: unknown) => e as Error);
  expect(err?.message).toBe("SIGNING_KEY is not a valid P-256 private JWK");
  expect(String(err?.stack ?? "")).not.toContain("SECRETPART");
  expect(JSON.stringify(err, Object.getOwnPropertyNames(err ?? {}))).not.toContain("SECRETPART");
});
