import { calculateJwkThumbprint, exportJWK, generateKeyPair, type JWK } from "jose";

/** New ES256 private JWK (P-256) with `alg` and `kid` (RFC 7638 thumbprint). */
export async function generateSigningJwk(): Promise<JWK> {
  const { privateKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y });
  return { ...jwk, alg: "ES256", kid };
}
