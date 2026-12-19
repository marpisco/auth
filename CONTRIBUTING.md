# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Setup
1. Install [Bun](https://bun.sh).
2. `bun install` and `bun run design:copy` (copies the shared design into `public/_design/`).
3. Copy `.dev.vars.example` to `.dev.vars` and fill in throwaway local values. Never commit `.dev.vars`.

## Checks
`bun run typecheck` and `bun run test` must pass; CI runs them on every push and pull request.

## Commits
[Conventional Commits](https://www.conventionalcommits.org/): `type(scope): short message`, with a body that says
what changed and why.

## Pull requests
Keep them focused, describe how you tested, and link the issue they close.

## Reporting
Bugs and ideas: [Issues](https://github.com/marpisco/auth/issues). Security problems: see [SECURITY.md](SECURITY.md),
never a public issue.
