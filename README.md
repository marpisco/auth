# auth

Passkey-only sign-in and a small OpenID Connect provider for Marco's apps, at
[auth.marcopisco.com](https://auth.marcopisco.com). One Cloudflare Worker with D1: users, groups, passkeys, one-time
setup links, sessions, admin pages and the OIDC endpoints. No passwords, no email, no sign-up: an admin creates a user
and hands over a setup link that registers a passkey.

## Local development

```
bun install
bun run build                                   # copies @marpisco/design into public/_design/<version>/
cp .dev.vars.example .dev.vars                  # then paste a throwaway key: bun scripts/generate-signing-key.ts
bunx wrangler d1 migrations apply auth --local
bun scripts/dev-seed.ts                          # local D1 only: sample users, groups, client, sessions
bun run dev                                      # http://localhost:18788
```

`dev-seed` prints local session tokens and a setup link for trying the pages. Passkeys work on `localhost` with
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
| Flow | authorization code, PKCE S256, `state` and `nonce` required |
| Client auth | `client_secret_basic`, `client_secret_post` |
| Scopes | `openid email profile groups` |
| ID token | ES256 with `kid`; `sub`, `email`, `email_verified`, `name`, `groups`; 1 h, no refresh tokens |

Clients (redirect URIs, allowed group, secret) are managed on `/admin/clients`. A user outside the client's group is
refused at `/oauth2/authorize`.

## Licence

GPL-3.0 (see `LICENSE`).
