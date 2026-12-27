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
import { insertRow, svgLogo, unusableHash, USER_AGENTS } from "./lib/rows";

const { values } = parseArgs({ options: { local: { type: "boolean" }, remote: { type: "boolean" } } });
if (values.remote) {
  console.error("dev-seed only runs against the local D1. refusing --remote.");
  process.exit(1);
}

const now = nowS();
const day = 86_400;
const admin = newId("usr"), user = newId("usr"), ss = newId("grp"), family = newId("grp");
const adminToken = randomToken(), userToken = randomToken(), openLink = randomToken();
// Local dev password for user@example.test (allowed + set) so the password sign-in can be tried: see README.
const DEV_PASSWORD_PHC = "$argon2id$v=19$m=65536,t=3,p=4$YApQvMTK1cxqM2u1gfK3vw$MgWm6M2KuVEKC/DAzmiBHtbjdj6m/LU/iDk8tfRnHDI";
const link = async (userId: string, created: number, used: number | null, by: string) =>
  insertRow("setup_links", { id: newId("sul"), user_id: userId, token_hash: await unusableHash(), created_by: by, created_at: created, expires_at: created + SETUP_LINK_TTL_S, used_at: used });
const session = async (userId: string, token: string, ua: string) =>
  insertRow("sessions", { id: newId("ses"), token_hash: await hashToken(token), user_id: userId, user_agent: ua, created_at: now, verified_at: now, expires_at: now + SESSION_TTL_S, last_seen_at: now });
const client = async (row: { id: string; name: string; redirect: string; postLogout?: string; group: string; everyone?: number; mcp?: number; launch?: string; logo?: string; created: number }) =>
  insertRow("clients", {
    id: row.id, name: row.name, secret_hash: await unusableHash(), redirect_uris: JSON.stringify([row.redirect]),
    post_logout_redirect_uris: JSON.stringify(row.postLogout ? [row.postLogout] : []), allowed_group_id: row.group,
    everyone: row.everyone ?? 0, mcp: row.mcp ?? 0, launch_url: row.launch ?? null, logo: row.logo ?? null, created_at: row.created,
  });

await d1Execute(
  [
    ...["refresh_tokens", "audit_log", "api_keys", "auth_codes", "clients", "webauthn_challenges", "sessions", "setup_links", "passkeys", "memberships", "groups", "users"].map((t) => `DELETE FROM ${t}`),
    insertRow("users", { id: admin, email: "admin@example.test", username: "admin", name: "Admin Example", is_admin: 1, disabled: 0, password_allowed: 1, created_at: now - 30 * day }),
    insertRow("users", { id: user, email: "user@example.test", username: "user", name: "User Example", is_admin: 0, disabled: 0, password_allowed: 1, password_hash: DEV_PASSWORD_PHC, created_at: now - 10 * day }),
    insertRow("groups", { id: ss, name: "ss", description: "screenshot dashboard", created_at: now - 30 * day }),
    insertRow("groups", { id: family, name: "family", description: "home apps", created_at: now - 20 * day }),
    insertRow("memberships", { user_id: admin, group_id: ss, created_at: now - 30 * day }),
    await client({ id: "ss", name: "screenshots", redirect: "http://localhost:8788/auth/callback", postLogout: "http://localhost:8788/", group: ss, launch: "http://localhost:8788/dashboard", logo: svgLogo("ss", "#7ee787"), created: now - 30 * day }),
    await client({ id: "photos", name: "photos", redirect: "https://photos.example.test/auth/callback", group: family, everyone: 1, launch: "https://photos.example.test/", logo: svgLogo("ph", "#8fb8ff"), created: now - 5 * day }),
    await client({ id: "claude", name: "claude (mcp)", redirect: "https://claude.ai/api/mcp/auth_callback", group: ss, mcp: 1, created: now - 1 * day }),
    insertRow("api_keys", { id: newId("key"), owner_id: admin, label: "claude code on laptop", key_prefix: randomToken(6), key_hash: await unusableHash(), created_at: now - 3 * day, last_used_at: now - 3600 }),
    insertRow("setup_links", { id: newId("sul"), user_id: user, token_hash: await hashToken(openLink), created_by: admin, created_at: now, expires_at: now + SETUP_LINK_TTL_S }),
    await link(user, now - 2 * day, now - day, admin),
    await link(admin, now - 20 * day, null, "cli"),
    // Display-only passkey row (its key can't sign anything) so account pages look like a real account.
    insertRow("passkeys", { id: newId("pk"), user_id: admin, credential_id: randomToken(16), public_key: new Uint8Array(1), counter: 0, transports: '["internal"]', name: "laptop", backed_up: 1, created_at: now - 30 * day, last_used_at: now - day }),
    await session(admin, adminToken, USER_AGENTS.chrome),
    await session(user, userToken, USER_AGENTS.iphone),
    await session(user, randomToken(), USER_AGENTS.edge),
    await session(user, randomToken(), USER_AGENTS.firefox),
    await session(admin, randomToken(), USER_AGENTS.curl),
  ],
  "local",
);

console.log("local throwaway values (local D1 only):");
console.log(`admin session token: ${adminToken}`);
console.log(`user session token:  ${userToken}`);
console.log(`open setup link:     ${setupUrl(LOCAL_ISSUER, openLink)}`);
