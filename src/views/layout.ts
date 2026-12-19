import { button, escapeHtml, inlineForm, notice, page, prompt } from "@marpisco/design";
import type { User } from "../db/users";
import { html } from "../lib/http";
import type { Ctx } from "../lib/router";

export interface LayoutOptions {
  title: string;
  body: string;
  user?: User | null;
  path: string;
  csrf: string;
  scripts?: string[];
  /** false: no "user@auth:path$ title" header line (the page draws its own prompt). */
  header?: boolean;
}

export const AUTH_CSS = "/auth.css";
/** Optional token overrides (public/theme.css), loaded last. */
export const THEME_CSS = "/theme.css";

function firstName(user: User): string {
  return (user.name.trim().split(/\s+/)[0] || user.email.split("@")[0]).toLowerCase();
}

/** Hidden CSRF field for every POST form. */
export function csrfField(csrf: string): string {
  return `<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">`;
}

/** A one-button POST form (with CSRF), for actions in tables and pages. */
export function postButton(opts: { action: string; label: string; csrf: string; variant?: "primary" | "danger" | "ghost"; fields?: Record<string, string> }): string {
  const extra = Object.entries(opts.fields ?? {})
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join("");
  return `<form method="post" action="${escapeHtml(opts.action)}">${csrfField(opts.csrf)}${extra}${button({ label: opts.label, type: "submit", variant: opts.variant })}</form>`;
}

/** Several POST actions in one line: one form, one submit button per action (formaction). */
export function actionButtons(csrf: string, actions: { action: string; label: string; variant?: "primary" | "danger" | "ghost" }[]): string {
  const buttons = actions
    .map((a) => `<button class="d-btn${a.variant ? ` d-btn--${a.variant}` : ""}" type="submit" formaction="${escapeHtml(a.action)}">${escapeHtml(a.label)}</button>`)
    .join(" ");
  return `<form method="post" action="${escapeHtml(actions[0]?.action ?? "")}">${csrfField(csrf)}${buttons}</form>`;
}

function nav(user: User, csrf: string): string {
  const admin = user.isAdmin ? ` <a href="/admin/users">admin</a>` : "";
  const signOut = inlineForm({ action: "/signout", html: csrfField(csrf) + button({ label: "sign out", type: "submit", variant: "link" }) });
  return `<nav aria-label="main"><a href="/account">account</a> ${admin ? `${admin.trim()} ` : ""}${signOut}</nav>`;
}

export function layout(opts: LayoutOptions): string {
  const head =
    `<meta name="csrf-token" content="${escapeHtml(opts.csrf)}"><link rel="stylesheet" href="${AUTH_CSS}"><link rel="stylesheet" href="${THEME_CSS}">` +
    (opts.scripts ?? []).map((s) => `<script type="module" src="${escapeHtml(s)}"></script>`).join("");
  const user = opts.user ? firstName(opts.user) : "guest";
  const header = `<header>${prompt({ user, host: "auth", path: opts.path, command: opts.title })}${opts.user ? nav(opts.user, opts.csrf) : ""}</header>`;
  return page({ title: `${opts.title} · auth`, head, html: `${opts.header === false ? "" : header}${opts.body}` });
}

export function errorPage(c: Ctx, status: number, title: string, message: string): Response {
  const body = `<h1>${escapeHtml(title)}</h1>${notice({ kind: "error", html: `<p>${escapeHtml(message)}</p>` })}`;
  return html(layout({ title, body, user: c.session?.user, path: c.url.pathname, csrf: c.csrf }), { status });
}
