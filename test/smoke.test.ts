import { generateRegistrationOptions } from "@simplewebauthn/server";
import { env, exports } from "cloudflare:workers";
import { importJWK, SignJWT } from "jose";
import { expect, it } from "vitest";

it("unknown path answers 404", async () => {
  const res = await exports.default.fetch(`${env.ISSUER}/nope`);
  expect(res.status).toBe(404);
});
it("simplewebauthn runs in workerd", async () => {
  const o = await generateRegistrationOptions({ rpName: "t", rpID: env.RP_ID, userName: "a@b.c" });
  expect(o.challenge).toMatch(/^[A-Za-z0-9_-]+$/);
});
it("jose signs ES256 with the SIGNING_KEY binding", async () => {
  const key = await importJWK(JSON.parse(env.SIGNING_KEY), "ES256");
  const jwt = await new SignJWT({ a: 1 }).setProtectedHeader({ alg: "ES256" }).sign(key);
  expect(jwt.split(".")).toHaveLength(3);
});
