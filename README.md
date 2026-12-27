<picture><source media="(max-width: 767px)" srcset=".github/banner-narrow.svg"><img src=".github/banner.svg" alt="auth banner" width="100%"></picture>

# auth

Passkey-first sign-in and a small OpenID Connect provider. One Cloudflare Worker with D1: users, groups, passkeys,
one-time setup links, sessions, admin pages and the OIDC endpoints. No emails sent and no sign-up: an admin creates a user and
hands over a setup link that registers a passkey. Passwords are off unless an admin allows them for a user.

[![CI](https://github.com/marpisco/auth/actions/workflows/ci.yml/badge.svg)](https://github.com/marpisco/auth/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/github/license/marpisco/auth)](LICENSE)
[![Live](https://img.shields.io/badge/live-auth.marcopisco.com-7ee787)](https://auth.marcopisco.com)<br>
[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/marpisco/auth)

## How it works

- The sign-in page reads like an ssh session: type a user name (or nothing) and press Enter. Passkeys are
  discoverable, so the name is only a hint; users an admin allowed a password get ssh's password prompt instead.
- Users manage their passkeys (and password, if allowed) at `/account`. Creating a permanent credential needs a recent
  check: a sign-in or setup link in the last 5 minutes, or a passkey confirmation on `/account`. That covers adding a
  passkey, setting a first password, and, under `/admin`, creating a user, a setup link, an API key or an app (or
  changing an app or its secret), so a stolen session cookie alone can't plant one. Changing a password asks for the
  current one instead.
- Admins manage users, groups, apps (OIDC clients), setup links, sessions and API keys under `/admin`.
- Apps sign users in through the standard authorization code flow with PKCE. An app can be limited to one group.
- A daily cron removes expired sessions, codes, challenges, refresh tokens and setup links.

## Make it yours

### Deploy

Use the **Deploy to Cloudflare** button above. It copies the repository to your GitHub account, creates the Worker and
its D1 database, and asks for:

- `SIGNING_KEY`: the private key that signs tokens. Generate one with `bun scripts/generate-signing-key.ts` and keep a
  copy somewhere safe.
- `ISSUER`, `RP_ID`, `SITE_NAME`, `ADMIN_CONTACT`: leave them empty for now (see below).

The deploy command, `bun run deploy`, applies the D1 migrations and then deploys. The Worker answers on its
`*.workers.dev` address.

By hand, from a clone:

```
bun install
bunx wrangler login
bunx wrangler d1 create auth                     # once: the database the config binds as DB
bun scripts/generate-signing-key.ts | bunx wrangler secret put SIGNING_KEY
bun run deploy                                   # migrations, then the Worker
```

`wrangler.jsonc` is a template: no routes, no resource IDs. Its `env.production` section is the maintainer's own
instance; ignore it, or replace it with yours and deploy with `--env production`.

### Set your domain

With the vars empty, the Worker uses its own address: the issuer is its `https://` origin, and the passkey domain
(`RP_ID`) and the sign-in prompt's host (`SITE_NAME`) are its host name. That is fine on `workers.dev` alone.

When you add a custom domain (Workers → your Worker → Settings → Domains & Routes), set the vars in `wrangler.jsonc`
or the dashboard, so every token and passkey belongs to one address:

| Var | Example | Used for |
|---|---|---|
| `ISSUER` | `https://auth.example.com` | the OIDC issuer and every link the app writes |
| `RP_ID` | `auth.example.com` | the passkey domain. Passkeys stay tied to it, so set it before users register |
| `SITE_NAME` | `example.com` | the host in the sign-in prompt, `guest@example.com:~$ ssh user@example.com` |
| `ADMIN_CONTACT` | `Ana` | "ask Ana for a setup link"; empty means "the admin" |

Set `ISSUER` and `RP_ID` before your apps and users rely on the `workers.dev` address: changing them later breaks
existing passkeys and apps' issuer checks.

### First admin

From a clone of your repository, signed in with `bunx wrangler login`:

```
bun scripts/bootstrap-admin.ts --email <email> --name <name>
```

It refuses when an admin already exists, and prints a one-time setup link (valid 7 days). Open it to register your
passkey. If `ISSUER` is not set, it prints the path: open it on your Worker's address.

### Restyle

The look comes from [`@marpisco/design`](https://github.com/marpisco/design). Two ways to change it:

- **`public/theme.css`**: loaded after the design CSS, empty by default. Override the design tokens there, for example
  `:root { --accent: #ffb86c; }`. The tokens are `--bg`, `--text`, `--heading`, `--muted`, `--subtle`, `--accent`,
  `--accent-hover`, `--date`, `--stack`, `--danger`, `--surface`, `--border` and `--font-mono`.
- **A forked design**: fork `marpisco/design`, change it, and point the `@marpisco/design` line in `package.json` at
  your fork.

## Local development

```
bun install
bun run build                                   # copies @marpisco/design into public/_design/<version>/
cp .dev.vars.example .dev.vars                  # then paste a throwaway key: bun scripts/generate-signing-key.ts
bunx wrangler d1 migrations apply DB --local
bun scripts/dev-seed.ts                          # local D1 only: sample users, groups, client, sessions
bun run dev                                      # http://localhost:18788
```

`dev-seed` prints local session tokens and a setup link for trying the pages; `user` signs in with the local-only
password `correct horse battery staple` (password sign-in is opt-in per user, allowed by an admin). Passkeys work on
`localhost`: with the vars empty, the issuer is `http://localhost:18788` and `RP_ID` is `localhost`.

`bun run seed:preview` fills the previews database (`env.preview`) with demo data for branch previews; with `--local`
it fills the local copy, and `--dry-run` only lists what it would add.

## Tests

```
bun run test        # vitest in workerd (D1, Web Crypto, the real request path)
bun run typecheck
```

## Operations

- Signing key (once; keep a copy): `bun scripts/generate-signing-key.ts | bunx wrangler secret put SIGNING_KEY`
- First admin (refuses when an admin exists): `bun scripts/bootstrap-admin.ts --email <email> --name <name>`
- Break-glass setup link for an existing user: `bun scripts/setup-link.ts --email <email>`
- Scripts default to the remote D1; add `--local` for the local one, and `--env <name>` for a wrangler environment.
- Deploy: `bun run deploy` (applies D1 migrations, then deploys).

## OIDC

| | |
|---|---|
| Issuer | the `ISSUER` var (or the Worker's own origin) |
| Discovery | `/.well-known/openid-configuration` |
| Endpoints | `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo`, `/oauth2/jwks`, `/oauth2/logout` |
| Flow | authorization code, PKCE S256 and `state` required; `nonce` optional (echoed in the ID token when sent) |
| Prompt | `prompt=none` never shows a page: no session or a stale one → `login_required`, user outside the group → `access_denied`; `prompt=login` and `max_age` (seconds, `0` = always) ask to sign in again |
| Client auth | `client_secret_basic`, `client_secret_post` |
| Scopes | `openid email profile groups` |
| ID token | ES256 with `kid`; `sub`, `auth_time`, `email`, `email_verified`, `name`, `groups`, `sid` (an opaque hash of the session it was issued in); 1 h, no refresh tokens |
| Logout | `/oauth2/logout` signs out at once only when `id_token_hint` carries the current session's `sid`; any other hint (older token, another session, none) gets a confirmation page first. `post_logout_redirect_uri` must be registered on the client |

Clients (redirect URIs, allowed group, secret) are managed on `/admin/clients`. Redirect URIs match exactly, except that one
`*` may stand for part of the first host label (letters, digits and hyphens), for previews whose address changes:
`https://*-app.<account>.workers.dev/auth/callback`. At least three labels must follow it, and MCP apps cannot use it. A user outside the client's group is
refused at `/oauth2/authorize`.

## Admin API and MCP

Admins create API keys on `/admin/api-keys` (`ak_…`, shown once, revocable). With one:

```
curl -H "Authorization: Bearer ak_…" <issuer>/api/v1/users
```

`/api/v1` has users, groups and members, apps (OIDC clients), setup links and sessions (GET/POST/PATCH/DELETE as the
admin pages allow). Every write is recorded in the `audit_log` table (who, through which key or app, what, which id).

`<issuer>/mcp` serves the same operations as MCP tools (Streamable HTTP, stateless).

- **Claude Code**: `claude mcp add --transport http auth <issuer>/mcp --header "Authorization: Bearer ak_…"`
- **Claude (custom connector)**: on `/admin/clients` add an app with the redirect URI
  `https://claude.ai/api/mcp/auth_callback`, tick **mcp client**, and keep the secret. In Claude, add a custom connector
  with the URL `<issuer>/mcp` and, under advanced settings, that client id and secret. Claude finds the sign-in through
  `/.well-known/oauth-protected-resource/mcp`; only admins can authorize it. Authorizing the connector asks you to sign
  in again if your last check is older than 5 minutes.
  The connector keeps access with single-use refresh tokens for at most 30 days from that sign-in, then signs in again.
  They end with the user's sessions: removing a passkey, setting a password, an admin revoking one of the user's
  sessions, forbidding or clearing the password, demoting or disabling the user all disconnect it.
  A refresh token presented again within 10 s of its use (a retry) is refused without revoking the grant; later
  reuse revokes it. A refused refresh means re-authorizing the connector, and re-authorizing after a credential change
  is what ends a grant someone else may hold.

## Security

See [SECURITY.md](SECURITY.md). Private vulnerability reporting becomes available when the repository is public.

## Licence

GPL-3.0 (see `LICENSE`).
