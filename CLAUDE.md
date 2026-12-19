# auth

`AGENTS.md` is a symlink to this file. Edit `CLAUDE.md` only.

Passkey-only sign-in and a small OpenID Connect provider for Marco's apps at https://auth.marcopisco.com. One Cloudflare
Worker (TypeScript, Bun) with D1. See `README.md` for operations, OIDC and the admin API.

## Commands

- `bun install --frozen-lockfile`, then `bun run design:copy` (copies `@marpisco/design` into `public/_design/<version>/`; `build` does the same).
- `bun run typecheck` (worker + scripts), `bunx vitest run` (workerd, real D1), `bunx wrangler deploy --dry-run`.
- `bun run dev` (needs `.dev.vars`, see `.dev.vars.example`; seed with `bun scripts/dev-seed.ts`).

## Layout

`src/index.ts` entry (fetch + cron), `src/app.ts` routing, `src/routes/` pages and endpoints, `src/oidc/` provider,
`src/admin/` admin service and API-key bearer auth, `src/db/` one file per table, `src/views/` HTML, `src/lib/` helpers,
`migrations/` D1 SQL, `scripts/` operator scripts, `test/` vitest.

## Rules

- Deploys: pushing to `main` deploys production through Cloudflare Workers Builds. Run typecheck, tests and the
  dry run first. There is no deploy workflow in GitHub Actions on purpose.
- `argon2-wasm-edge` is pinned to an exact version on purpose (security review). Do not use a range.
- Never log URLs that contain `/setup/<token>`; `invocation_logs` and traces stay off in `wrangler.jsonc`.
- Secrets live in Cloudflare (`SIGNING_KEY`) or the git-ignored `.dev.vars`. Never commit them.
- Look comes from `@marpisco/design` (terminal style, no window chrome). Do not invent styles here.
- Conventional Commits; English only.
