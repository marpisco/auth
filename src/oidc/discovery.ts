import { SCOPES } from "../config";
import { json } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { MCP_SCOPE } from "./access";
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
    claims_supported: ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "email", "email_verified", "name", "groups"],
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
  // RFC 8414: OAuth clients (MCP) look here before the OpenID path. Same document plus what only MCP clients get:
  // the mcp scope and refresh tokens.
  {
    method: "GET",
    path: "/.well-known/oauth-authorization-server",
    handler: async (c) =>
      json(
        {
          ...discoveryDocument(c.env.ISSUER),
          scopes_supported: [...SCOPES, MCP_SCOPE],
          grant_types_supported: ["authorization_code", "refresh_token"],
        },
        { headers: PUBLIC_HOUR },
      ),
  },
  // RFC 9728: what /mcp is and which server issues tokens for it.
  ...["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"].map((path) => ({
    method: "GET" as const,
    path,
    handler: async (c: Ctx) =>
      json(
        {
          resource: `${c.env.ISSUER}/mcp`,
          authorization_servers: [c.env.ISSUER],
          scopes_supported: [MCP_SCOPE],
          bearer_methods_supported: ["header"],
          resource_name: "auth admin (MCP)",
        },
        { headers: PUBLIC_HOUR },
      ),
  })),
  {
    method: "GET",
    path: "/oauth2/jwks",
    handler: async (c) => json({ keys: [(await getSigningKey(c.env)).publicJwk] }, { headers: PUBLIC_HOUR }),
  },
];
