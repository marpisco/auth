import { escapeHtml, field, table, section } from "@marpisco/design";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { COOKIES } from "../config";
import { challengeCookie, createChallenge, takeChallenge } from "../db/challenges";
import { deletePasskey, getPasskeyByCredentialId, insertPasskey, listPasskeys } from "../db/passkeys";
import { deleteOtherSessions } from "../db/sessions";
import { groupNamesForUser } from "../db/users";
import { passkeyName, readJson } from "../lib/body";
import { clearCookie, parseCookies } from "../lib/cookies";
import { html, json, redirect } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { nowS } from "../lib/time";
import { formatTime, noticeFromQuery, type NoticeMap } from "../views/format";
import { errorPage, layout, postButton } from "../views/layout";
import { PASSKEY_SCRIPT, passkeyButton } from "../views/passkey";
import { registrationOptions, verifyRegistration } from "../webauthn";

const NOTICES: NoticeMap = {
  added: { kind: "success", text: "passkey added." },
  removed: { kind: "success", text: "passkey removed. other devices were signed out." },
  "last-passkey": { kind: "error", text: "you can't remove your only passkey. add another one first." },
};

function fail(): Response {
  const res = json({ error: "adding the passkey failed. try again." }, { status: 400 });
  res.headers.append("Set-Cookie", clearCookie(COOKIES.challenge));
  return res;
}

async function page(c: Ctx): Promise<Response> {
  const user = c.session!.user;
  const [groups, passkeys] = await Promise.all([groupNamesForUser(c.env.DB, user.id), listPasskeys(c.env.DB, user.id)]);
  const profile =
    `<p><span class="muted">name</span> ${escapeHtml(user.name)}</p>` +
    `<p><span class="muted">email</span> ${escapeHtml(user.email)}</p>` +
    `<p><span class="muted">groups</span> ${groups.length ? groups.map((g) => `<code>${escapeHtml(g)}</code>`).join(" ") : "none"}</p>`;
  const rows = passkeys.map((p) => [
    escapeHtml(p.name),
    formatTime(p.createdAt),
    formatTime(p.lastUsedAt),
    p.backedUp ? "yes" : "no",
    postButton({ action: `/account/passkeys/${encodeURIComponent(p.id)}/delete`, label: "remove", csrf: c.csrf, variant: "danger" }),
  ]);
  const passkeyTable = table({ columns: ["name", "created", "last used", "synced", ""], rows, empty: "no passkeys" });
  const add =
    `<form data-passkey-form>${field({ label: "passkey name", name: "name", value: "passkey", hint: "e.g. laptop or phone", autocomplete: "off" })}</form>` +
    passkeyButton({ kind: "create", label: "add a passkey", options: "/account/passkeys/options", verify: "/account/passkeys/verify" });
  const body =
    `<h1>account</h1>${noticeFromQuery(c, NOTICES)}` +
    section({ command: "whoami", html: profile }) +
    section({ command: "ls passkeys", html: passkeyTable }) +
    section({ command: "passkey add", html: add });
  return html(layout({ title: "account", body, user, path: "/account", csrf: c.csrf, scripts: [PASSKEY_SCRIPT] }));
}

async function addOptions(c: Ctx): Promise<Response> {
  const user = c.session!.user;
  const opts = await registrationOptions(c.env, user, await listPasskeys(c.env.DB, user.id));
  const id = await createChallenge(c.env.DB, { challenge: opts.challenge, purpose: "add", userId: user.id });
  return json(opts, { headers: { "Set-Cookie": challengeCookie(id) } });
}

async function addVerify(c: Ctx): Promise<Response> {
  const db = c.env.DB;
  const user = c.session!.user;
  const body = await readJson(c.request);
  const challengeId = parseCookies(c.request.headers.get("Cookie")).get(COOKIES.challenge);
  const challenge = challengeId ? await takeChallenge(db, challengeId, "add", nowS()) : null;
  if (!challenge || challenge.userId !== user.id || !body || typeof body.response !== "object" || body.response === null) return fail();
  const credential = await verifyRegistration(c.env, body.response as RegistrationResponseJSON, challenge.challenge);
  if (!credential || (await getPasskeyByCredentialId(db, credential.credentialId))) return fail();
  await insertPasskey(db, { ...credential, userId: user.id, name: passkeyName(body.name) });
  const res = json({ redirect: "/account?notice=added" });
  res.headers.append("Set-Cookie", clearCookie(COOKIES.challenge));
  return res;
}

async function remove(c: Ctx): Promise<Response> {
  const session = c.session!;
  const result = await deletePasskey(c.env.DB, session.userId, c.params.id);
  if (result === "not_found") return errorPage(c, 404, "not found", "that passkey isn't on your account.");
  if (result === "last") return redirect("/account?notice=last-passkey");
  // A removed passkey may be a lost device: end the sessions it could have started, keep this one.
  await deleteOtherSessions(c.env.DB, session.userId, session.id);
  return redirect("/account?notice=removed");
}

export const accountRoutes: Route[] = [
  { method: "GET", path: "/account", auth: "user", handler: page },
  { method: "POST", path: "/account/passkeys/options", auth: "user", handler: addOptions },
  { method: "POST", path: "/account/passkeys/verify", auth: "user", handler: addVerify },
  { method: "POST", path: "/account/passkeys/:id/delete", auth: "user", handler: remove },
];
