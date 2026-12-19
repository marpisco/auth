// Local D1 only: wipes it and fills it with throwaway data for development and the visual review.
//   bun scripts/dev-seed.ts
import { parseArgs } from "node:util";
import { SESSION_TTL_S, SETUP_LINK_TTL_S } from "../src/config";
import { setupUrl } from "../src/db/setupLinks";
import { newId } from "../src/lib/ids";
import { nowS } from "../src/lib/time";
import { hashToken, randomToken } from "../src/lib/tokens";
import { LOCAL_ISSUER } from "./lib/config";
import { d1Execute } from "./lib/d1";
import { sqlString as s } from "./lib/sql";

const { values } = parseArgs({ options: { local: { type: "boolean" }, remote: { type: "boolean" } } });
if (values.remote) {
  console.error("dev-seed only runs against the local D1. refusing --remote.");
  process.exit(1);
}

const now = nowS();
const day = 86_400;
const admin = newId("usr"), user = newId("usr"), ss = newId("grp"), family = newId("grp");
const adminToken = randomToken(), userToken = randomToken(), openLink = randomToken();
const link = async (userId: string, created: number, used: number | null, by: string) =>
  `INSERT INTO setup_links (id, user_id, token_hash, created_by, created_at, expires_at, used_at) VALUES (${s(newId("sul"))}, ${s(userId)}, ${s(await hashToken(randomToken()))}, ${s(by)}, ${created}, ${created + SETUP_LINK_TTL_S}, ${used ?? "NULL"})`;
const session = async (userId: string, token: string, ua: string) =>
  `INSERT INTO sessions (id, token_hash, user_id, user_agent, created_at, expires_at, last_seen_at) VALUES (${s(newId("ses"))}, ${s(await hashToken(token))}, ${s(userId)}, ${s(ua)}, ${now}, ${now + SESSION_TTL_S}, ${now})`;

await d1Execute(
  [
    ...["audit_log", "api_keys", "auth_codes", "clients", "webauthn_challenges", "sessions", "setup_links", "passkeys", "memberships", "groups", "users"].map((t) => `DELETE FROM ${t}`),
    `INSERT INTO users (id, email, username, name, is_admin, disabled, created_at) VALUES (${s(admin)}, 'admin@example.test', 'admin', 'Admin Example', 1, 0, ${now - 30 * day})`,
    `INSERT INTO users (id, email, username, name, is_admin, disabled, created_at) VALUES (${s(user)}, 'user@example.test', 'user', 'User Example', 0, 0, ${now - 10 * day})`,
    `INSERT INTO groups (id, name, description, created_at) VALUES (${s(ss)}, 'ss', 'screenshot dashboard', ${now - 30 * day})`,
    `INSERT INTO groups (id, name, description, created_at) VALUES (${s(family)}, 'family', 'home apps', ${now - 20 * day})`,
    `INSERT INTO memberships (user_id, group_id, created_at) VALUES (${s(admin)}, ${s(ss)}, ${now - 30 * day})`,
    `INSERT INTO clients (id, name, secret_hash, redirect_uris, post_logout_redirect_uris, allowed_group_id, created_at) VALUES ('ss', 'screenshots', ${s(await hashToken(randomToken()))}, '["http://localhost:8788/auth/callback"]', '["http://localhost:8788/"]', ${s(ss)}, ${now - 30 * day})`,
    `INSERT INTO setup_links (id, user_id, token_hash, created_by, created_at, expires_at) VALUES (${s(newId("sul"))}, ${s(user)}, ${s(await hashToken(openLink))}, ${s(admin)}, ${now}, ${now + SETUP_LINK_TTL_S})`,
    await link(user, now - 2 * day, now - day, admin),
    await link(admin, now - 20 * day, null, "cli"),
    // Display-only passkey row (its key can't sign anything) so account pages look like a real account.
    `INSERT INTO passkeys (id, user_id, credential_id, public_key, counter, transports, name, backed_up, created_at, last_used_at) VALUES (${s(newId("pk"))}, ${s(admin)}, ${s(randomToken(16))}, X'00', 0, '["internal"]', 'laptop', 1, ${now - 30 * day}, ${now - day})`,
    await session(admin, adminToken, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0 Safari/537.36"),
    await session(user, userToken, "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) Mobile/15E148 Safari/604.1"),
  ],
  "local",
);

console.log("local throwaway values (local D1 only):");
console.log(`admin session token: ${adminToken}`);
console.log(`user session token:  ${userToken}`);
console.log(`open setup link:     ${setupUrl(LOCAL_ISSUER, openLink)}`);
