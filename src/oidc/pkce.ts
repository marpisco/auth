import { base64url } from "../lib/tokens";

export async function s256(verifier: string): Promise<string> {
  return base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

export function isValidVerifier(v: string): boolean {
  return /^[A-Za-z0-9._~-]{43,128}$/.test(v);
}

export function isValidChallenge(c: string): boolean {
  return /^[A-Za-z0-9_-]{43}$/.test(c);
}
