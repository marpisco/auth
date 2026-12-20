import { escapeHtml, field, section } from "@marpisco/design";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { COOKIES } from "../config";
import { challengeCookie, createChallenge, takeChallenge } from "../db/challenges";
import { getPasskeyByCredentialId, insertPasskeyStatement, listPasskeys } from "../db/passkeys";
import { createSession, deleteSession, sessionCookie } from "../db/sessions";
import { consumeSetupLinkStatement, findUsableSetupLink } from "../db/setupLinks";
import { getUser } from "../db/users";
import { passkeyName, readJson } from "../lib/body";
import { clearCookie, parseCookies } from "../lib/cookies";
import { html, json } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { nowS } from "../lib/time";
import { hashToken } from "../lib/tokens";
import { errorPage, layout } from "../views/layout";
import { PASSKEY_SCRIPT, passkeyButton } from "../views/passkey";
import { registrationOptions, verifyRegistration } from "../webauthn";

const GONE = "this setup link was used, has expired, or is wrong. ask for a new one.";

function fail(status: number, error: string): Response {
  const res = json({ error }, { status });
  res.headers.append("Set-Cookie", clearCookie(COOKIES.challenge));
  return res;
}

async function page(c: Ctx): Promise<Response> {
  const token = c.params.token;
  const link = await findUsableSetupLink(c.env.DB, token, nowS());
  const user = link && (await getUser(c.env.DB, link.userId));
  if (!link || !user) return errorPage(c, 410, "setup link not valid", GONE);
  const base = `/setup/${encodeURIComponent(token)}`;
  const body =
    `<h1 class="sr-only">set up a passkey</h1>` +
    section({
      command: `ssh-keygen -t passkey -C ${user.email}`,
      html:
        `<p>hi ${escapeHtml(user.name)}. create a passkey for <code>${escapeHtml(user.email)}</code> on this device. you'll use it to sign in, no password needed.</p>` +
        `<form data-passkey-form>${field({ label: "passkey name", name: "name", value: "passkey", hint: "so you can tell your devices apart, e.g. laptop or phone", autocomplete: "off" })}</form>` +
        passkeyButton({ kind: "create", label: "create passkey", options: `${base}/options`, verify: `${base}/verify` }),
    });
  return html(layout({ title: "set up a passkey", body, path: "/setup", csrf: c.csrf, user: c.session?.user, scripts: [PASSKEY_SCRIPT] }));
}

async function options(c: Ctx): Promise<Response> {
  const link = await findUsableSetupLink(c.env.DB, c.params.token, nowS());
  const user = link && (await getUser(c.env.DB, link.userId));
  if (!link || !user) return json({ error: GONE }, { status: 410 });
  const opts = await registrationOptions(c.env, user, await listPasskeys(c.env.DB, user.id));
  const id = await createChallenge(c.env.DB, { challenge: opts.challenge, purpose: "setup", userId: user.id, setupLinkId: link.id });
  return json(opts, { headers: { "Set-Cookie": challengeCookie(id) } });
}

async function verify(c: Ctx): Promise<Response> {
  const db = c.env.DB;
  const now = nowS();
  const body = await readJson(c.request);
  const challengeId = parseCookies(c.request.headers.get("Cookie")).get(COOKIES.challenge);
  const challenge = challengeId ? await takeChallenge(db, challengeId, "setup", now) : null;
  if (!challenge || !body || typeof body.response !== "object" || body.response === null) {
    return fail(400, "setting up the passkey failed. try again.");
  }
  const link = await db
    .prepare("SELECT id, user_id FROM setup_links WHERE token_hash = ?")
    .bind(await hashToken(c.params.token))
    .first<{ id: string; user_id: string }>();
  if (!link || link.id !== challenge.setupLinkId) return fail(400, "setting up the passkey failed. try again.");

  const credential = await verifyRegistration(c.env, body.response as RegistrationResponseJSON, challenge.challenge);
  if (!credential || (await getPasskeyByCredentialId(db, credential.credentialId))) {
    return fail(400, "setting up the passkey failed. try again.");
  }
  // Spend the link and store the passkey in one transaction: the insert only runs if the link was still open and its
  // user still enabled, and a failing insert rolls the link back to unused.
  const { statement: insert } = insertPasskeyStatement(
    db,
    { ...credential, userId: link.user_id, name: passkeyName(body.name) },
    { afterChange: true },
  );
  const [consumed] = await db.batch([consumeSetupLinkStatement(db, link.id, now), insert]);
  if (consumed.meta.changes !== 1) return fail(410, GONE);
  if (c.session) await deleteSession(db, c.session.id);
  const { token } = await createSession(db, link.user_id, c.request.headers.get("User-Agent") ?? "");
  const res = json({ redirect: "/account" });
  res.headers.append("Set-Cookie", sessionCookie(token));
  res.headers.append("Set-Cookie", clearCookie(COOKIES.challenge));
  return res;
}

export const setupRoutes: Route[] = [
  { method: "GET", path: "/setup/:token", handler: page },
  { method: "POST", path: "/setup/:token/options", handler: options },
  { method: "POST", path: "/setup/:token/verify", handler: verify },
];
