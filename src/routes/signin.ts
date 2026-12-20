import { escapeHtml } from "@marpisco/design";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { isoBase64URL } from "@simplewebauthn/server/helpers";
import { COOKIES } from "../config";
import { challengeCookie, createChallenge, takeChallenge } from "../db/challenges";
import { getPasskeyByCredentialId, recordPasskeyUse } from "../db/passkeys";
import { createSession, deleteSession, sessionCookie } from "../db/sessions";
import { getLoginRecord, getUser, getUserByLogin } from "../db/users";
import { clientBucket } from "../lib/ip";
import { Argon2BusyError, DUMMY_PHC, passwordHasher } from "../lib/password";
import { readJson, str } from "../lib/body";
import { clearCookie, parseCookies } from "../lib/cookies";
import { html, json, redirect, safeReturnTo } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { nowS } from "../lib/time";
import { layout } from "../views/layout";
import { PASSKEY_SCRIPT } from "../views/passkey";
import { authenticationOptions, verifyAuthentication } from "../webauthn";

type FailReason = "no_challenge" | "unknown_credential" | "user_handle" | "disabled" | "verify_failed";

function fail(reason: FailReason): Response {
  console.log(JSON.stringify({ event: "signin_failed", reason }));
  const res = json({ error: "sign-in failed. try again." }, { status: 400 });
  res.headers.append("Set-Cookie", clearCookie(COOKIES.challenge));
  return res;
}

function decodeUserHandle(handle: string): string | null {
  try {
    return isoBase64URL.toUTF8String(handle);
  } catch {
    return null;
  }
}

async function page(c: Ctx): Promise<Response> {
  const returnTo = safeReturnTo(c.url.searchParams.get("return_to"), c.env.ISSUER);
  // reauth=1: /oauth2/authorize wants a fresh sign-in (prompt=login or max_age), so show the prompt anyway.
  if (c.session && c.url.searchParams.get("reauth") !== "1") return redirect(returnTo);
  // An ssh session: `guest@<site>:~$ ssh [user]@<site>`. The user box is only an autofill hint
  // (passkeys are discoverable); Enter or [enter] starts the passkey prompt, passkey.js prints the output lines.
  const site = escapeHtml(c.env.SITE_NAME);
  const prompt =
    `<p class="d-prompt"><span class="d-prompt-id">guest@${site}</span><span class="d-prompt-sep">:</span><span class="d-prompt-path">~</span><span class="d-prompt-sign">$</span> ` +
    `<span class="d-prompt-cmd">ssh </span><span class="ssh-target"><input class="ssh-user" name="user" type="text" size="4" autocomplete="username webauthn" autofocus placeholder="user" aria-label="user (optional)" autocapitalize="off" spellcheck="false">` +
    `<span class="ssh-cursor" aria-hidden="true"></span><span class="d-prompt-cmd">@${site}</span></span>` +
    `<button class="ssh-enter" type="submit" aria-label="sign in">[enter]</button></p>`;
  const body =
    `<h1 class="sr-only">sign in</h1><div class="ssh">` +
    `<div data-ssh-log aria-live="polite"></div>` +
    `<form class="ssh-line" data-passkey-form data-start="/signin/start" data-site="${site}">${prompt}<input type="hidden" name="returnTo" value="${escapeHtml(returnTo)}"></form>` +
    `<form class="ssh-line" data-ssh-password="/signin/password" method="post" action="/signin/password" hidden><p><label class="ssh-pass-label" for="ssh-pass"></label> ` +
    `<input id="ssh-pass" class="ssh-user ssh-pass" type="password" name="password" autocomplete="current-password" size="1"><span class="ssh-cursor" aria-hidden="true"></span></p></form>` +
    `<p class="ssh-actions"><button class="d-btn d-btn--primary" type="button" data-passkey="get" data-options="/signin/options" data-verify="/signin/verify">use passkey</button></p>` +
    `<p class="ssh-comment"># no passkey yet? ask ${escapeHtml(c.env.ADMIN_CONTACT)} for a setup link.</p>` +
    `<noscript><p class="ssh-comment"># this page needs JavaScript for passkeys.</p></noscript></div>`;
  return html(layout({ title: "sign in", body, path: "/signin", csrf: c.csrf, scripts: [PASSKEY_SCRIPT], header: false }));
}

/**
 * Which method the typed user signs in with. Unknown and disabled users answer "password" (the password step then
 * fails after a dummy hash check), so the only thing this reveals is that a name is passkey-only.
 */
async function start(c: Ctx): Promise<Response> {
  if (!(await c.env.SIGNIN_IP_LIMITER.limit({ key: `start:${clientBucket(c.request)}` })).success) return tooMany();
  const body = await readJson(c.request);
  const login = str(body?.user)?.trim() ?? "";
  if (!login) return json({ method: "passkey" });
  const user = await getUserByLogin(c.env.DB, login);
  if (!user || user.disabled) return json({ method: "password" });
  return json({ method: user.passwordAllowed && user.hasPassword ? "password" : "passkey" });
}

const DENIED = { error: "permission denied" };

function tooMany(): Response {
  console.log(JSON.stringify({ event: "password_signin_limited" }));
  return json({ error: "too many attempts" }, { status: 429, headers: { "Retry-After": "60" } });
}

/**
 * Password sign-in for users an admin allowed one. Rate-limited per IP before any work, then per account (the user's
 * id, or the typed name for unknown names) after one lookup; every path checks exactly one argon2 hash (a dummy one
 * for unknown, disabled and not-allowed users), so they all take as long.
 */
async function passwordSignin(c: Ctx): Promise<Response> {
  const db = c.env.DB;
  const body = await readJson(c.request);
  const login = (str(body?.user) ?? "").trim().toLowerCase();
  const password = str(body?.password) ?? "";
  if (!(await c.env.SIGNIN_IP_LIMITER.limit({ key: `password:${clientBucket(c.request)}` })).success) return tooMany();
  if (!login || !password || password.length > 128) return json(DENIED, { status: 401 });

  const record = await getLoginRecord(db, login);
  const accountKey = record ? `user:${record.user.id}` : `login:${login}`;
  if (!(await c.env.SIGNIN_ACCOUNT_LIMITER.limit({ key: accountKey })).success) return tooMany();
  const user = record?.user;
  const phc = user && !user.disabled && user.passwordAllowed ? record.passwordHash : null;
  let ok: boolean;
  try {
    ok = (await passwordHasher.verify(password, phc ?? DUMMY_PHC)) && phc !== null;
  } catch (err) {
    // A flood of attempts filled this isolate's argon2 queue: refuse instead of queueing without bound.
    if (err instanceof Argon2BusyError) return json({ error: "busy" }, { status: 503, headers: { "Retry-After": "5" } });
    throw err;
  }
  if (!ok || !user) {
    console.log(JSON.stringify({ event: "password_signin_failed" }));
    return json(DENIED, { status: 401 });
  }
  if (c.session) await deleteSession(db, c.session.id);
  const { token } = await createSession(db, user.id, c.request.headers.get("User-Agent") ?? "");
  const res = json({ redirect: safeReturnTo(str(body?.returnTo) ?? null, c.env.ISSUER), name: user.name });
  res.headers.append("Set-Cookie", sessionCookie(token));
  return res;
}

// Every passkey is discoverable (residentKey required), so the browser finds it without a list. The email field
// is only an autofill hint: answering differently for known emails would reveal accounts and credential ids.
async function options(c: Ctx): Promise<Response> {
  const opts = await authenticationOptions(c.env);
  const id = await createChallenge(c.env.DB, { challenge: opts.challenge, purpose: "signin" });
  return json(opts, { headers: { "Set-Cookie": challengeCookie(id) } });
}

async function verify(c: Ctx): Promise<Response> {
  const db = c.env.DB;
  const body = await readJson(c.request);
  const challengeId = parseCookies(c.request.headers.get("Cookie")).get(COOKIES.challenge);
  const challenge = challengeId ? await takeChallenge(db, challengeId, "signin", nowS()) : null;
  if (!challenge) return fail("no_challenge");

  const response = body?.response as AuthenticationResponseJSON | undefined;
  if (!response || typeof response !== "object" || typeof response.id !== "string") return fail("unknown_credential");
  const passkey = await getPasskeyByCredentialId(db, response.id);
  if (!passkey) return fail("unknown_credential");

  const handle = response.response?.userHandle;
  if (handle && decodeUserHandle(handle) !== passkey.userId) return fail("user_handle");

  const user = await getUser(db, passkey.userId);
  if (!user || user.disabled) return fail("disabled");

  const result = await verifyAuthentication(c.env, response, challenge.challenge, passkey);
  if (!result) return fail("verify_failed");

  const now = nowS();
  await recordPasskeyUse(db, passkey.id, result.newCounter, now);
  if (c.session) await deleteSession(db, c.session.id);
  const { token } = await createSession(db, user.id, c.request.headers.get("User-Agent") ?? "");
  const res = json({ redirect: safeReturnTo(str(body?.returnTo) ?? null, c.env.ISSUER), name: user.name });
  res.headers.append("Set-Cookie", sessionCookie(token));
  res.headers.append("Set-Cookie", clearCookie(COOKIES.challenge));
  return res;
}

export const signinRoutes: Route[] = [
  { method: "GET", path: "/signin", handler: page },
  { method: "POST", path: "/signin/start", handler: start },
  { method: "POST", path: "/signin/password", handler: passwordSignin },
  { method: "POST", path: "/signin/options", handler: options },
  { method: "POST", path: "/signin/verify", handler: verify },
];
