import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
import type { Passkey } from "./db/passkeys";
import type { User } from "./db/users";

const ALGORITHMS = [-7, -257]; // ES256, RS256

function expectedOrigin(env: Env): string {
  return new URL(env.ISSUER).origin;
}

export function registrationOptions(env: Env, user: User, existing: Passkey[]): Promise<PublicKeyCredentialCreationOptionsJSON> {
  return generateRegistrationOptions({
    rpName: env.RP_ID, // the name authenticators show next to the passkey
    rpID: env.RP_ID,
    userID: new TextEncoder().encode(user.id),
    userName: user.email,
    userDisplayName: user.name,
    attestationType: "none",
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    supportedAlgorithmIDs: ALGORITHMS,
    excludeCredentials: existing.map((p) => ({ id: p.credentialId, transports: p.transports })),
  });
}

export async function verifyRegistration(
  env: Env,
  response: RegistrationResponseJSON,
  expectedChallenge: string,
): Promise<Omit<Passkey, "id" | "userId" | "name" | "createdAt" | "lastUsedAt"> | null> {
  try {
    const v = await verifyRegistrationResponse({
      response,
      expectedChallenge,
      expectedOrigin: expectedOrigin(env),
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
      supportedAlgorithmIDs: ALGORITHMS,
    });
    if (!v.verified) return null;
    const { credential, credentialBackedUp } = v.registrationInfo;
    return {
      credentialId: credential.id,
      publicKey: credential.publicKey,
      counter: credential.counter,
      transports: credential.transports ?? [],
      backedUp: credentialBackedUp,
    };
  } catch {
    return null;
  }
}

/** Discoverable sign-in: no allowCredentials, so the answer reveals nothing about accounts. */
export function authenticationOptions(env: Env): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return generateAuthenticationOptions({ rpID: env.RP_ID, userVerification: "required", allowCredentials: [] });
}

const SESSION_TAG_BYTES = 16;

/** The challenge's last bytes: a hash of the session it was issued to, so another session can't redeem it. */
async function sessionTag(sessionId: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`reverify:${sessionId}`));
  return new Uint8Array(digest).slice(0, SESSION_TAG_BYTES);
}

/**
 * Re-check of the signed-in user before a sensitive change: only their own passkeys, user verification required.
 * The challenge is 32 random bytes followed by a tag of `sessionId` (see reverifyChallengeFor).
 */
export async function reverifyOptions(env: Env, passkeys: Passkey[], sessionId: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
  const challenge = new Uint8Array(32 + SESSION_TAG_BYTES);
  crypto.getRandomValues(challenge.subarray(0, 32));
  challenge.set(await sessionTag(sessionId), 32);
  return generateAuthenticationOptions({
    rpID: env.RP_ID,
    userVerification: "required",
    challenge,
    allowCredentials: passkeys.map((p) => ({ id: p.credentialId, transports: p.transports })),
  });
}

/** Whether a stored reverify challenge (base64url) was issued to `sessionId`. */
export async function reverifyChallengeFor(challenge: string, sessionId: string): Promise<boolean> {
  let bytes: Uint8Array;
  try {
    bytes = isoBase64URL.toBuffer(challenge);
  } catch {
    return false;
  }
  if (bytes.length !== 32 + SESSION_TAG_BYTES) return false;
  const tag = await sessionTag(sessionId);
  return tag.every((b, i) => b === bytes[32 + i]);
}

export async function verifyAuthentication(
  env: Env,
  response: AuthenticationResponseJSON,
  expectedChallenge: string,
  passkey: Passkey,
): Promise<{ newCounter: number } | null> {
  try {
    const v = await verifyAuthenticationResponse({
      response,
      expectedChallenge,
      expectedOrigin: expectedOrigin(env),
      expectedRPID: env.RP_ID,
      requireUserVerification: true,
      credential: { id: passkey.credentialId, publicKey: passkey.publicKey, counter: passkey.counter, transports: passkey.transports },
    });
    return v.verified ? { newCounter: v.authenticationInfo.newCounter } : null;
  } catch {
    return null;
  }
}
