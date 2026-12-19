import { safeEqual } from "./tokens";

export function isSameOrigin(request: Request, issuer: string): boolean {
  const origin = request.headers.get("Origin");
  return origin !== null && origin === new URL(issuer).origin;
}

export function csrfOk(cookieToken: string | undefined, submitted: string | null): boolean {
  if (!cookieToken || !submitted) return false;
  return safeEqual(cookieToken, submitted);
}
