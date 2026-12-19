import { button, escapeHtml, field, table, section } from "@marpisco/design";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { COOKIES } from "../config";
import { listUserApps } from "../db/clients";
import { logoVersion } from "../lib/logo";
import { challengeCookie, createChallenge, takeChallenge } from "../db/challenges";
import { deletePasskey, getPasskeyByCredentialId, insertPasskey, listPasskeys } from "../db/passkeys";
import { deleteOtherSessions } from "../db/sessions";
import { getPasswordHash, groupNamesForUser, setPassword } from "../db/users";
import { passkeyName, readForm, readJson } from "../lib/body";
import { passwordHasher } from "../lib/password";
import { clearCookie, parseCookies } from "../lib/cookies";
import { html, json, redirect } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { nowS } from "../lib/time";
import { formatTime, noticeFromQuery, type NoticeMap } from "../views/format";
import { csrfField, errorPage, layout, postButton } from "../views/layout";
import { PASSKEY_SCRIPT, passkeyButton } from "../views/passkey";
import { registrationOptions, verifyRegistration } from "../webauthn";

const NOTICES: NoticeMap = {
  added: { kind: "success", text: "passkey added." },
  removed: { kind: "success", text: "passkey removed. other devices were signed out." },
  "last-passkey": { kind: "error", text: "you can't remove your only passkey. add another one first." },
  "password-set": { kind: "success", text: "password saved. other devices were signed out." },
  "password-short": { kind: "error", text: "use 12 to 128 characters." },
  "password-mismatch": { kind: "error", text: "the two passwords don't match." },
  "password-wrong": { kind: "error", text: "the current password is wrong." },
  "password-limited": { kind: "error", text: "too many attempts. wait a minute and try again." },
  "password-reauth": { kind: "error", text: "to set a first password, sign out and sign in again with your passkey, then set it within 10 minutes." },
};

const MIN_PASSWORD = 12;
/** Setting the first password needs a sign-in this recent (there is no current password to ask for). */
const FRESH_SIGNIN_S = 600;
const MAX_PASSWORD = 128;

/** The apps this user can open, with their logos. */
async function appsSection(c: Ctx): Promise<string> {
  const apps = await listUserApps(c.env.DB, c.session!.userId);
  if (apps.length === 0) return "";
  const items = await Promise.all(
    apps.map(async (app) => {
      const img = app.logo
        ? `<img class="auth-logo" src="/apps/${encodeURIComponent(app.id)}/logo?v=${await logoVersion(app.logo)}" alt="">`
        : `<span class="auth-logo" aria-hidden="true"></span>`;
      return `<li><a href="${escapeHtml(app.launchUrl ?? "#")}">${img}<span>${escapeHtml(app.name)}</span></a></li>`;
    }),
  );
  return section({ command: "ls apps", html: `<ul class="auth-apps">${items.join("")}</ul>` });
}

/** Shown only when an admin allowed this user a password. */
function passwordSection(c: Ctx): string {
  const user = c.session!.user;
  if (!user.passwordAllowed) return "";
  const current = user.hasPassword
    ? field({ label: "current password", name: "current", type: "password", required: true, autocomplete: "current-password" })
    : "";
  const form =
    `<p>${user.hasPassword ? "a password is set. passkeys keep working too." : "no password yet. passkeys keep working too."}</p>` +
    `<form method="post" action="/account/password">${csrfField(c.csrf)}${current}` +
    field({ label: "new password", name: "password", type: "password", required: true, autocomplete: "new-password", hint: "12 to 128 characters" }) +
    field({ label: "new password again", name: "confirm", type: "password", required: true, autocomplete: "new-password" }) +
    `<p>${button({ label: user.hasPassword ? "change password" : "set password", type: "submit", variant: "primary" })}</p></form>`;
  return section({ command: "passwd", html: form });
}

async function changePassword(c: Ctx): Promise<Response> {
  const user = c.session!.user;
  if (!user.passwordAllowed) return errorPage(c, 403, "no access", "an admin hasn't allowed a password for this account.");
  const form = await readForm(c.request);
  const password = form.get("password") ?? "";
  if (password.length < MIN_PASSWORD || password.length > MAX_PASSWORD) return redirect("/account?notice=password-short");
  if (password !== (form.get("confirm") ?? "")) return redirect("/account?notice=password-mismatch");
  if (!user.hasPassword && nowS() - c.session!.createdAt > FRESH_SIGNIN_S) return redirect("/account?notice=password-reauth");
  if (user.hasPassword) {
    // Its own key, so strangers failing sign-ins on this account can't lock the owner out of changing it.
    if (!(await c.env.SIGNIN_ACCOUNT_LIMITER.limit({ key: `acct-change:${user.id}` })).success) return redirect("/account?notice=password-limited");
    const phc = await getPasswordHash(c.env.DB, user.id);
    const current = (form.get("current") ?? "").slice(0, MAX_PASSWORD);
    if (!phc || !current || !(await passwordHasher.verify(current, phc))) return redirect("/account?notice=password-wrong");
  }
  await setPassword(c.env.DB, user.id, await passwordHasher.hash(password));
  // A new password ends every other session (one may belong to whoever knew the old one); this one stays.
  await deleteOtherSessions(c.env.DB, user.id, c.session!.id);
  return redirect("/account?notice=password-set");
}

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
    (await appsSection(c)) +
    section({ command: "ls passkeys", html: passkeyTable }) +
    section({ command: "passkey add", html: add }) +
    passwordSection(c);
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
  { method: "POST", path: "/account/password", auth: "user", handler: changePassword },
];
