import type { Session } from "../db/sessions";
import { redirect } from "./http";
import { nowS } from "./time";
import { safeEqual } from "./tokens";

export function isSameOrigin(request: Request, issuer: string): boolean {
  const origin = request.headers.get("Origin");
  return origin !== null && origin === new URL(issuer).origin;
}

export function csrfOk(cookieToken: string | undefined, submitted: string | null): boolean {
  if (!cookieToken || !submitted) return false;
  return safeEqual(cookieToken, submitted);
}

/**
 * How recently a session must have proved the user (a sign-in, a setup link, or a passkey re-check on /account) before
 * it may create a permanent credential: a passkey, a first password, a setup link, a user (with its setup link) or an
 * API key. A stolen session cookie alone then can't plant one.
 */
export const REVERIFY_WINDOW_S = 300;

export function recentlyVerified(session: Session): boolean {
  return nowS() - session.verifiedAt <= REVERIFY_WINDOW_S;
}

/** Where a stale admin form post goes: /account, whose `passkey add` section runs the re-check. */
export function adminReverifyRedirect(): Response {
  return redirect("/account?notice=reverify-admin");
}
