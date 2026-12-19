import { calculateJwkThumbprint, importJWK, jwtVerify, SignJWT, type JWK, type JWTPayload } from "jose";

interface SigningKey {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: JWK;
  kid: string;
}

// Derived from the immutable SIGNING_KEY secret, so safe to keep per isolate.
const cache = new Map<string, Promise<SigningKey>>();

const BAD_KEY = "SIGNING_KEY is not a valid P-256 private JWK";

/** Parse errors quote their input, so any failure becomes one fixed message (no cause) that holds nothing of the key. */
async function load(secret: string): Promise<SigningKey> {
  try {
    return await parse(secret);
  } catch {
    throw new Error(BAD_KEY);
  }
}

async function parse(secret: string): Promise<SigningKey> {
  const jwk = JSON.parse(secret) as JWK;
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.d) throw new Error(BAD_KEY);
  const publicPart = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
  const kid = await calculateJwkThumbprint(publicPart);
  const publicJwk: JWK = { ...publicPart, alg: "ES256", use: "sig", kid };
  const privateKey = (await importJWK({ ...jwk, alg: "ES256" }, "ES256")) as CryptoKey;
  const publicKey = (await importJWK(publicJwk, "ES256")) as CryptoKey;
  return { privateKey, publicKey, publicJwk, kid };
}

export function getSigningKey(env: Env): Promise<SigningKey> {
  let key = cache.get(env.SIGNING_KEY);
  if (!key) {
    key = load(env.SIGNING_KEY);
    key.catch(() => cache.delete(env.SIGNING_KEY));
    cache.set(env.SIGNING_KEY, key);
  }
  return key;
}

export async function signJwt(env: Env, payload: JWTPayload, typ: "JWT" | "at+jwt"): Promise<string> {
  const { privateKey, kid } = await getSigningKey(env);
  return new SignJWT(payload).setProtectedHeader({ alg: "ES256", kid, typ }).sign(privateKey);
}

export async function verifyOwnJwt(
  env: Env,
  token: string,
  opts: { typ: "JWT" | "at+jwt"; ignoreExpiry?: boolean },
): Promise<JWTPayload | null> {
  const { publicKey } = await getSigningKey(env);
  try {
    const { payload } = await jwtVerify(token, publicKey, {
      issuer: env.ISSUER,
      typ: opts.typ,
      algorithms: ["ES256"],
      clockTolerance: opts.ignoreExpiry ? Number.MAX_SAFE_INTEGER : 0,
    });
    return payload;
  } catch {
    return null;
  }
}
