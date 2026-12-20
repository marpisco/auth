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

/** Re-check of the signed-in user before a sensitive change: only their own passkeys, user verification required. */
export function reverifyOptions(env: Env, passkeys: Passkey[]): Promise<PublicKeyCredentialRequestOptionsJSON> {
  return generateAuthenticationOptions({
    rpID: env.RP_ID,
    userVerification: "required",
    allowCredentials: passkeys.map((p) => ({ id: p.credentialId, transports: p.transports })),
  });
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
