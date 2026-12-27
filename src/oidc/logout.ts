import { button, escapeHtml, linkButton } from "@marpisco/design";
import { COOKIES } from "../config";
import { getClient, matchesRedirectUri } from "../db/clients";
import { deleteSession } from "../db/sessions";
import { readForm } from "../lib/body";
import { clearCookie } from "../lib/cookies";
import { html, redirect } from "../lib/http";
import type { Ctx, Route } from "../lib/router";
import { csrfField, errorPage, layout } from "../views/layout";
import { sessionSid } from "./claims";
import { verifyOwnJwt } from "./keys";

const FIELDS = ["id_token_hint", "post_logout_redirect_uri", "state", "client_id"] as const;

type Resolved = { ok: false; message: string } | { ok: true; target: string | null; hintSub: string | null; hintSid: string | null };

async function resolve(c: Ctx, p: URLSearchParams): Promise<Resolved> {
  let clientId = p.get("client_id") || null;
  let hintSub: string | null = null;
  let hintSid: string | null = null;
  const hint = p.get("id_token_hint");
  if (hint) {
    const payload = await verifyOwnJwt(c.env, hint, { typ: "JWT", ignoreExpiry: true });
    if (!payload) return { ok: false, message: "the sign-out request from the app isn't valid." };
    hintSub = payload.sub ?? null;
    hintSid = typeof payload.sid === "string" ? payload.sid : null;
    const aud = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
    clientId = aud ?? clientId;
  }
  const uri = p.get("post_logout_redirect_uri");
  if (!uri) return { ok: true, target: null, hintSub, hintSid };
  const client = clientId ? await getClient(c.env.DB, clientId) : null;
  if (!client || !matchesRedirectUri(client.postLogoutRedirectUris, uri)) {
    return { ok: false, message: "this app's sign-out return address isn't registered." };
  }
  const target = new URL(uri);
  const state = p.get("state");
  if (state) target.searchParams.set("state", state);
  return { ok: true, target: target.toString(), hintSub, hintSid };
}

function signedOutPage(c: Ctx): Response {
  const body = `<h1>signed out</h1><p>you're signed out of auth on this device.</p><p>${linkButton({ label: "sign in again", href: "/signin", variant: "primary" })}</p>`;
  return html(layout({ title: "signed out", body, path: "/oauth2/logout", csrf: c.csrf }));
}

async function endSession(c: Ctx, target: string | null, status: 302 | 303): Promise<Response> {
  if (c.session) await deleteSession(c.env.DB, c.session.id);
  c.session = null;
  const res = target ? redirect(target, status) : signedOutPage(c);
  res.headers.append("Set-Cookie", clearCookie(COOKIES.session));
  return res;
}

async function logoutGet(c: Ctx): Promise<Response> {
  const p = c.url.searchParams;
  const r = await resolve(c, p);
  if (!r.ok) return errorPage(c, 400, "can't sign out", r.message);
  if (!c.session) return r.target ? redirect(r.target, 302) : signedOutPage(c);
  // Only a hint issued in this very session signs out without asking; an old token (or another session's) could
  // otherwise be replayed by whoever holds it to force a sign-out.
  if (r.hintSub === c.session.userId && r.hintSid !== null && r.hintSid === (await sessionSid(c.session.id))) {
    return endSession(c, r.target, 302);
  }

  const hidden = FIELDS.map((k) => p.get(k))
    .map((v, i) => (v ? `<input type="hidden" name="${FIELDS[i]}" value="${escapeHtml(v)}">` : ""))
    .join("");
  const body =
    `<h1>sign out of auth?</h1><p>an app asked to sign you out. you'll need your passkey to sign in again.</p>` +
    `<form method="post" action="/oauth2/logout">${csrfField(c.csrf)}${hidden}<p>${button({ label: "sign out", type: "submit", variant: "primary" })} ` +
    `${linkButton({ label: "stay signed in", href: "/account", variant: "ghost" })}</p></form>`;
  const formActionOrigins = r.target ? [new URL(r.target).origin] : [];
  return html(layout({ title: "sign out", body, user: c.session.user, path: "/oauth2/logout", csrf: c.csrf }), { formActionOrigins });
}

async function logoutPost(c: Ctx): Promise<Response> {
  const r = await resolve(c, await readForm(c.request));
  if (!r.ok) return errorPage(c, 400, "can't sign out", r.message);
  return endSession(c, r.target, 303);
}

export const logoutRoutes: Route[] = [
  { method: "GET", path: "/oauth2/logout", handler: logoutGet },
  { method: "POST", path: "/oauth2/logout", handler: logoutPost },
];
