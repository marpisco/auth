# auth

`AGENTS.md` is a symlink to this file. Edit `CLAUDE.md` only.

Passkey-only sign-in and a small OpenID Connect provider for Marco's apps at https://auth.marcopisco.com. One Cloudflare
Worker (TypeScript, Bun) with D1. See `README.md` for operations, OIDC and the admin API.

## Commands

- `bun install --frozen-lockfile`, then `bun run design:copy` (copies `@marpisco/design` into `public/_design/<version>/`; `build` does the same).
- `bun run typecheck` (worker + scripts), `bunx vitest run` (workerd, real D1),
  `bunx wrangler deploy --dry-run` and `bunx wrangler deploy --dry-run --env production`.
- `bun run dev` (needs `.dev.vars`, see `.dev.vars.example`; seed with `bun scripts/dev-seed.ts`).
- Operator scripts against production: add `--env production` (e.g. `bun scripts/setup-link.ts --email <e> --env production`).

## Config

- `wrangler.jsonc` top level is the fork template (workers.dev, no routes, no resource IDs, empty vars) used by the
  Deploy button and `bun run deploy`. Marco's live instance is `env.production` (Worker `auth`, custom domain, live D1
  id). vars, secrets, D1 and ratelimits are not inherited: change them in both places when needed.
- Vars: `ISSUER`, `RP_ID`, `SITE_NAME` (sign-in prompt host), `ADMIN_CONTACT` ("ask … for a setup link"). Empty values
  are filled per request in `src/lib/site.ts` (own https origin, its host, "the admin").
- Secrets are listed in `.dev.vars.example` (names only); the Deploy button prompts for them.
- `public/theme.css` is an optional token override, empty here. Production must stay pixel-identical.

## Layout

`src/index.ts` entry (fetch + cron), `src/app.ts` routing, `src/routes/` pages and endpoints, `src/oidc/` provider,
`src/admin/` admin service and API-key bearer auth, `src/db/` one file per table, `src/views/` HTML, `src/lib/` helpers,
`migrations/` D1 SQL, `scripts/` operator scripts, `test/` vitest.

## Rules

- Deploys: pushing to `main` deploys production through Cloudflare Workers Builds, whose deploy command must target
  `--env production` (`bunx wrangler d1 migrations apply DB --remote --env production && bunx wrangler deploy --env production`).
  Run typecheck, tests and both dry runs first. There is no deploy workflow in GitHub Actions on purpose.
- Previews: `<branch>-auth.nvld.workers.dev`. Workers Builds builds every pushed branch and comments the link on
  the pull request. Its preview commands, kept in the Cloudflare settings, skip forks and Dependabot, and
  `SKIP_DEPENDENCY_INSTALL=1` there stops their code from running first: keep both, since builds hold a token that can
  change production. Published with
  `bunx wrangler d1 migrations apply DB --remote --env preview && bun run seed:preview && bunx wrangler preview --env production`.
  `seed:preview` adds demo data and only ever writes to the previews database; `demo-admin` and `demo-user` sign in with
  the secret build variable `PREVIEW_PASSWORD` (16 to 128 characters; unset: they get no password). Test data only:
  D1 `auth-preview` and its own signing key, set with
  `wrangler preview base-config secret put SIGNING_KEY --env production`. A new binding must be added to `previews` too;
  `env.preview` is only for migrations and operator scripts (`--env preview`), never deployed.
- `argon2-wasm-edge` is pinned to an exact version on purpose (security review). Do not use a range.
- Never log URLs that contain `/setup/<token>`; `invocation_logs` and traces stay off in `wrangler.jsonc`.
- Secrets live in Cloudflare (`SIGNING_KEY`) or the git-ignored `.dev.vars`. Never commit them.
- Look comes from `@marpisco/design` (terminal style, no window chrome). Do not invent styles here.
- Conventional Commits; English only.
