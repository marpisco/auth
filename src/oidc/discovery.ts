import { SCOPES } from "../config";
import { json } from "../lib/http";
import type { Route } from "../lib/router";
import { getSigningKey } from "./keys";

const PUBLIC_HOUR = { "Cache-Control": "public, max-age=3600" };

export function discoveryDocument(issuer: string): Record<string, unknown> {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth2/authorize`,
    token_endpoint: `${issuer}/oauth2/token`,
    userinfo_endpoint: `${issuer}/oauth2/userinfo`,
    jwks_uri: `${issuer}/oauth2/jwks`,
    end_session_endpoint: `${issuer}/oauth2/logout`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["ES256"],
    scopes_supported: SCOPES,
    claims_supported: ["sub", "iss", "aud", "exp", "iat", "nonce", "email", "email_verified", "name", "groups"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    authorization_response_iss_parameter_supported: true,
  };
}

export const discoveryRoutes: Route[] = [
  {
    method: "GET",
    path: "/.well-known/openid-configuration",
    handler: async (c) => json(discoveryDocument(c.env.ISSUER), { headers: PUBLIC_HOUR }),
  },
  {
    method: "GET",
    path: "/oauth2/jwks",
    handler: async (c) => json({ keys: [(await getSigningKey(c.env)).publicJwk] }, { headers: PUBLIC_HOUR }),
  },
];
