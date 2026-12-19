import type { User } from "../db/users";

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
