import { env } from "cloudflare:workers";
import { expect, it } from "vitest";
import { createChallenge } from "../src/db/challenges";
import { createAuthCode } from "../src/db/codes";
import { createSession } from "../src/db/sessions";
import { createSetupLink } from "../src/db/setupLinks";
import { cleanup } from "../src/db/cleanup";
import { nowS } from "../src/lib/time";
import { seedClient, seedUser } from "./helpers/seed";

const ids = async (table: string, col = "id") =>
  (await env.DB.prepare(`SELECT ${col} AS v FROM ${table} ORDER BY ${col}`).all<{ v: string }>()).results.map((r) => r.v);

it("cleanup removes expired rows and keeps live ones", async () => {
  const now = nowS(); const day = 86400;
  const u = await seedUser(); await seedClient();
  const liveChl = await createChallenge(env.DB, { challenge: "a", purpose: "signin" });
  const oldChl = await createChallenge(env.DB, { challenge: "b", purpose: "signin" });
  await env.DB.prepare("UPDATE webauthn_challenges SET expires_at = ? WHERE id = ?").bind(now - 1, oldChl).run();

  const live = await createSession(env.DB, u.id, "a"); const old = await createSession(env.DB, u.id, "b");
  await env.DB.prepare("UPDATE sessions SET expires_at = ? WHERE id = ?").bind(now - 1, old.session.id).run();

  const code = { clientId: "ss", userId: u.id, redirectUri: "https://ss.nvld.dev/auth/callback", scope: "openid", nonce: "n", codeChallenge: "c", authTime: now, sessionId: live.session.id };
  await createAuthCode(env.DB, code); await createAuthCode(env.DB, code); await createAuthCode(env.DB, code);
  const codes = await ids("auth_codes", "code_hash");
  await env.DB.prepare("UPDATE auth_codes SET expires_at = ? WHERE code_hash = ?").bind(now - 2 * day, codes[1]).run();
  await env.DB.prepare("UPDATE auth_codes SET used_at = ? WHERE code_hash = ?").bind(now - 2 * day, codes[2]).run();

  const liveLink = await createSetupLink(env.DB, u.id, "cli"); const oldLink = await createSetupLink(env.DB, u.id, "cli");
  const usedLink = await createSetupLink(env.DB, u.id, "cli"); const recentUsed = await createSetupLink(env.DB, u.id, "cli");
  await env.DB.prepare("UPDATE setup_links SET expires_at = ? WHERE id = ?").bind(now - 31 * day, oldLink.link.id).run();
  await env.DB.prepare("UPDATE setup_links SET used_at = ? WHERE id = ?").bind(now - 31 * day, usedLink.link.id).run();
  await env.DB.prepare("UPDATE setup_links SET used_at = ? WHERE id = ?").bind(now - day, recentUsed.link.id).run();

  await cleanup(env.DB, now);
  expect(await ids("webauthn_challenges")).toEqual([liveChl]);
  expect(await ids("sessions")).toEqual([live.session.id]);
  expect(await ids("auth_codes", "code_hash")).toEqual([codes[0]]);
  expect(await ids("setup_links")).toEqual([liveLink.link.id, recentUsed.link.id].sort());
});
