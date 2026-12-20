// Lifetimes and names from the spec. Times are seconds.
export const SESSION_TTL_S = 2_592_000; // 30 days
export const SETUP_LINK_TTL_S = 604_800; // 7 days
export const CODE_TTL_S = 60;
export const TOKEN_TTL_S = 3_600;
export const CHALLENGE_TTL_S = 300;
export const REFRESH_TTL_S = 2_592_000; // 30 days, MCP clients only
export const REFRESH_REUSE_GRACE_S = 10; // a spent refresh token presented again this soon is a retry, not theft

export const SCOPES = ["openid", "email", "profile", "groups"] as const;

export const COOKIES = { session: "__Host-session", csrf: "__Host-csrf", challenge: "__Host-webauthn" } as const;
