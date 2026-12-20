import type { User } from "../db/users";
import { hashToken } from "../lib/tokens";

/**
 * The ID token `sid` for a session: a hash of the session row id (never the cookie token), so apps get a stable,
 * opaque value and logout can check that a hint came from the current session.
 */
export function sessionSid(sessionId: string): Promise<string> {
  return hashToken(`sid:${sessionId}`);
}

export function userClaims(user: User, groups: string[], scope: string[]): Record<string, unknown> {
  const claims: Record<string, unknown> = { sub: user.id };
  if (scope.includes("email")) {
    claims.email = user.email;
    claims.email_verified = true;
  }
  if (scope.includes("profile")) claims.name = user.name;
  if (scope.includes("groups")) claims.groups = groups;
  return claims;
}
