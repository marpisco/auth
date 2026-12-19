import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach } from "vitest";

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);

// The plugin isolates storage per test file, not per test: start every test with empty tables.
const TABLES = ["refresh_tokens", "audit_log", "api_keys", "auth_codes", "clients", "webauthn_challenges", "sessions", "setup_links", "passkeys", "memberships", "groups", "users"];
beforeEach(async () => {
  await env.DB.batch(TABLES.map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
});
