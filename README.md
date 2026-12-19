![auth banner](.github/banner.svg)

# auth

Passkey-only sign-in and a small OpenID Connect provider for Marco's apps, at
[auth.marcopisco.com](https://auth.marcopisco.com). One Cloudflare Worker with D1: users, groups, passkeys, one-time
setup links, sessions, admin pages and the OIDC endpoints. No passwords, no email, no sign-up: an admin creates a user
and hands over a setup link that registers a passkey.

[![CI](https://github.com/marpisco/auth/actions/workflows/ci.yml/badge.svg)](https://github.com/marpisco/auth/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/github/license/marpisco/auth)](LICENSE)
[![Live](https://img.shields.io/badge/live-auth.marcopisco.com-7ee787)](https://auth.marcopisco.com)<br>
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/marpisco/auth)

## Local development

```
bun install
bun run build                                   # copies @marpisco/design into public/_design/<version>/
cp .dev.vars.example .dev.vars                  # then paste a throwaway key: bun scripts/generate-signing-key.ts
bunx wrangler d1 migrations apply auth --local
bun scripts/dev-seed.ts                          # local D1 only: sample users, groups, client, sessions
bun run dev                                      # http://localhost:18788
```

`dev-seed` prints local session tokens and a setup link for trying the pages; `user` signs in with the local-only
password `correct horse battery staple` (password sign-in is opt-in per user, allowed by an admin). Passkeys work on `localhost` with
`RP_ID="localhost"`.

## Tests

```
bun run test        # vitest in workerd (D1, Web Crypto, the real request path)
bun run typecheck
```

## Operations

- Signing key (once; also save it in Bitwarden):
  `bun scripts/generate-signing-key.ts | bunx wrangler secret put SIGNING_KEY`
- First admin (refuses when an admin exists): `bun scripts/bootstrap-admin.ts --email <email> --name <name>`
- Break-glass setup link for an existing user: `bun scripts/setup-link.ts --email <email>`
- Scripts default to the remote D1; add `--local` for the local one.
- Deploy: `bun run deploy` (applies D1 migrations, then deploys). A daily cron removes expired rows.

## OIDC

| | |
|---|---|
| Issuer | `https://auth.marcopisco.com` |
| Discovery | `/.well-known/openid-configuration` |
| Endpoints | `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo`, `/oauth2/jwks`, `/oauth2/logout` |
| Flow | authorization code, PKCE S256 and `state` required; `nonce` optional (echoed in the ID token when sent) |
| Client auth | `client_secret_basic`, `client_secret_post` |
| Scopes | `openid email profile groups` |
| ID token | ES256 with `kid`; `sub`, `email`, `email_verified`, `name`, `groups`; 1 h, no refresh tokens |

Clients (redirect URIs, allowed group, secret) are managed on `/admin/clients`. A user outside the client's group is
refused at `/oauth2/authorize`.

## Admin API and MCP

Admins create API keys on `/admin/api-keys` (`ak_…`, shown once, revocable). With one:

```
curl -H "Authorization: Bearer ak_…" https://auth.marcopisco.com/api/v1/users
```

`/api/v1` has users, groups and members, apps (OIDC clients), setup links and sessions (GET/POST/PATCH/DELETE as the
admin pages allow). Every write is recorded in the `audit_log` table (who, through which key or app, what, which id).

`https://auth.marcopisco.com/mcp` serves the same operations as MCP tools (Streamable HTTP, stateless).

- **Claude Code**: `claude mcp add --transport http auth https://auth.marcopisco.com/mcp --header "Authorization: Bearer ak_…"`
- **Claude (custom connector)**: on `/admin/clients` add an app with the redirect URI
  `https://claude.ai/api/mcp/auth_callback`, tick **mcp client**, and keep the secret. In Claude, add a custom connector
  with the URL `https://auth.marcopisco.com/mcp` and, under advanced settings, that client id and secret. Claude
  finds the sign-in through `/.well-known/oauth-protected-resource/mcp`; only admins can authorize it.


## Deploy

Pushing to `main` deploys production: Cloudflare Workers Builds is connected to this repository and reports each build on
the commit. There is no deploy job in GitHub Actions. The **Deploy to Cloudflare** button above creates your own copy of the
Worker; it works once the repository is public (it is private for now).

## Security

See [SECURITY.md](SECURITY.md). Private vulnerability reporting becomes available when the repository is public.

## Licence

GPL-3.0 (see `LICENSE`).
